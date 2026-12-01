"""Shard an ERT suite and collect Edebug definition coverage."""
from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import tempfile
import time
from collections.abc import Callable
from dataclasses import asdict, dataclass, replace
from itertools import zip_longest
from pathlib import Path
from typing import NotRequired, TypedDict, TypeGuard

if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from quality_gate import policy, resources, test_results
from quality_gate.adapter_core import (
    AdapterContext,
    AdapterDescriptor,
    deferred_measurement,
    spec_budget,
    suite_spec,
)
from quality_gate.adapter_core import ElispTestsSpec as ElispTestsSpec
from quality_gate.files import MeasurementUnavailableError, select_files
from quality_gate.gate_result import (
    CheckResult,
    TestEvidence,
    TimedCheck,
    check_result,
    finish_test_result,
    tests_result,
)
from quality_gate.json_input import array, load_json
from quality_gate.json_input import field as json_field
from quality_gate.policy import (
    DEFAULT_TESTS_BUDGET_SECONDS,
    GateError,
    IntegerBounds,
    ParsedSpec,
    RawTable,
    UsageError,
    config_error,
    integer,
    optional_string_list,
    string,
)
from quality_gate.runner import (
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

ELISP_MINIMUM_VERSION = "30.1"
_VERSION_TEXT_LIMIT = 128
_ERT_OUTCOMES = {
    "ert-test-passed": (test_results.Outcome.PASSED, test_results.Outcome.FAILED),
    "ert-test-failed": (test_results.Outcome.PASSED, test_results.Outcome.FAILED),
    "ert-test-skipped": (test_results.Outcome.SKIPPED, test_results.Outcome.SKIPPED),
    "ert-test-quit": (test_results.Outcome.NOT_RUN, test_results.Outcome.ERRORED),
    "ert-test-aborted-with-non-local-exit": (test_results.Outcome.NOT_RUN, test_results.Outcome.ERRORED),
}

def _numeric_version(version: str) -> bool:
    """Bound total parsing work and each integer conversion independently of Python's limit."""
    return (len(version) <= _VERSION_TEXT_LIMIT
            and re.fullmatch(r"[0-9]{1,9}(?:\.[0-9]{1,9})+", version) is not None)


def _version_excerpt(version: str) -> str:
    return version[:_VERSION_TEXT_LIMIT] + ("..." if len(version) > _VERSION_TEXT_LIMIT else "")


def _version_probe_reason(child: RunResult, emacs: str) -> str | None:
    if child.execution != "completed" or child.returncode != 0:
        shown = _version_excerpt(child.error or child.combined_text)
        return (f"expected Emacs command {emacs!r} to report its version, got "
                f"exit {child.returncode}, execution {child.execution}: {shown}")
    if child.output_truncated or len(child.combined_text) > _VERSION_TEXT_LIMIT:
        shown = _version_excerpt(child.combined_text)
        return (f"expected complete Emacs version output of at most {_VERSION_TEXT_LIMIT} characters "
                f"from command {emacs!r}, got {shown!r}")
    return None


def version_reason(child: RunResult, emacs: str, minimum: str) -> str | None:
    """Explain why an Emacs version probe failed or failed to establish the minimum version."""
    failure = _version_probe_reason(child, emacs)
    if failure is not None:
        return failure
    version = child.combined_text.strip()
    if not _numeric_version(version):
        shown = _version_excerpt(version)
        return (f"expected a numeric Emacs version from command {emacs!r}, got {shown!r}; "
                f"minimum required is {minimum}")
    if tuple(map(int, version.split("."))) < tuple(map(int, minimum.split("."))):
        return f"found Emacs {version}; minimum required is Emacs {minimum}"
    return None


def probe_version(context: AdapterContext, emacs: str) -> tuple[str | None, CheckResult | None]:
    """Return the accepted Emacs version or a preflight failure before loading measured code."""
    start = time.monotonic()
    descriptor = context.check.descriptor
    assert descriptor is not None
    budget = descriptor.budget(context.check.spec)
    mark_step("Emacs version check")
    child = run([emacs, "-Q", "--batch", "--eval", "(princ emacs-version)"],
                cwd=context.root, limits=RunLimits(budget_seconds=budget))
    reason = version_reason(child, emacs, ELISP_MINIMUM_VERSION)
    if reason is None:
        return child.combined_text.strip(), None
    print(f"{context.prefix}: {reason}", file=sys.stderr)
    return None, check_result(context.check, start, "fail" if child.execution == "budget" else "unsupported",
                               execution=child.execution, budget_seconds=budget, reason=reason,
                               diagnostics=child.diagnostics())


def validate_report_version(document: object, version: str) -> None:
    """Reject a child report whose interpreter version does not match the parent probe."""
    if isinstance(document, dict) and "emacs_version" in document:
        reported = document["emacs_version"]
        if reported != version:
            shown = _version_excerpt(reported if isinstance(reported, str) else repr(reported))
            raise ValueError(f"Emacs version {version} from preflight, got {shown!r}")


def _resolved_path(root: Path, target: Path, path: Path, key: str, kind: str) -> Path:
    try:
        return (root / target).resolve()
    except (OSError, RuntimeError) as error:
        raise config_error(path, key, f"a repository-relative {kind}", str(error)) from error


def _safe_relative(value: str, target: Path) -> bool:
    return bool(value.strip()) and "\0" not in value and not target.is_absolute() and ".." not in target.parts


def _relative_path(root: Path | None, value: str, path: Path, key: str, kind: str) -> None:
    if root is None:
        return
    target = Path(value)
    if not _safe_relative(value, target):
        raise config_error(path, key, f"a repository-relative {kind}", repr(value))
    resolved = _resolved_path(root, target, path, key, kind)
    if not resolved.is_relative_to(root.resolve()):
        raise config_error(path, key, f"a repository-relative {kind}", repr(value))
    exists = resolved.is_file() if kind == "regular file" else resolved.is_dir()
    if not exists:
        raise config_error(path, key, f"a {kind}", f"{value!r} is missing or not a {kind}")


def common_spec(
    raw: dict[str, object], root: Path | None, path: Path, key: str
) -> tuple[tuple[str, ...], str, int]:
    """Read normalized Emacs load directories, executable and budget shared by lint and test checks."""
    load_path = optional_string_list(raw, "load_path", path, f"{key}.load_path")
    for index, directory in enumerate(load_path):
        _relative_path(root, directory, path, f"{key}.load_path[{index}]", "directory")
    emacs = string(raw, "emacs", path, f"{key}.emacs") if "emacs" in raw else "emacs"
    if "\0" in emacs:
        raise config_error(path, f"{key}.emacs", "a command without NUL", repr(emacs))
    budget = integer(
                 raw,
                 "budget_seconds",
                 path,
                 f"{key}.budget_seconds",
                 bounds=IntegerBounds(default=DEFAULT_TESTS_BUDGET_SECONDS, minimum=1))
    return load_path, emacs, budget


def _parse_spec(raw: dict[str, object], root: Path | None, path: Path, key: str) -> ElispTestsSpec:
    """Validate the ERT suite and its load settings against the configured source root."""
    suite = string(raw, "suite", path, f"{key}.suite")
    _relative_path(root, suite, path, f"{key}.suite", "regular file")
    return ElispTestsSpec(suite, *common_spec(raw, root, path, key))


def lisp_string(value: str) -> str:
    """Quote a Python string for literal interpolation into a batch Emacs form."""
    return json.dumps(value, ensure_ascii=False)


def _command(spec: ElispTestsSpec, root: Path, files: list[str], stage: Path, result: Path) -> list[str]:
    directories = [item for directory in spec.load_path for item in ("-L", directory)]
    paths = " ".join(lisp_string(name) for name in files)
    form = (f"(qg-elisp-stage-run {lisp_string(str(root) + os.sep)} '({paths}) "
            f"{lisp_string(spec.suite)} {lisp_string(str(result))})")
    return [spec.emacs, "-Q", "--batch", *directories, "-l", str(stage), "--eval", form]


def _stage(directory: Path, index: int, workers: int, ready: Path) -> None:
    source = Path(__file__).with_name("elisp") / "qg-elisp-child.el"
    stage = directory / "stage.el"
    text = source.read_text(encoding="utf-8").replace("qg-elisp-child", "qg-elisp-stage")
    if workers > 1:
        text += f"\n(setq qg-elisp-stage--shard '({index} {workers} {lisp_string(str(ready))}))\n"
    stage.write_text(text, encoding="utf-8")


class _ErtResult(TypedDict):
    """Preserve the occurrence identity, native state and timing reported for one ERT case."""
    position: int
    id: str
    outcome: str
    expected: bool
    duration_seconds: int | float
    worker_pid: object
    started_at: object
    ended_at: object
    condition: NotRequired[str]


class _ErtDefinition(TypedDict):
    symbol: str
    file: str
    position: int
    stop_points: int
    reached: int
    visits: NotRequired[list[int]]


class _ErtReport(TypedDict):
    emacs_version: object
    selected: int
    passed: int
    failed: int
    skipped: int
    selected_ids: list[str]
    test_results: list[_ErtResult]
    definitions: list[_ErtDefinition]


type TestRecord = test_results.TestRecord
type ErtTranslator = Callable[[list[_ErtResult]], list[TestRecord]]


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

    @property
    def ready(self) -> Path:
        return self.directory / "workers.json"

    def workdir(self, index: int) -> Path:
        return self.directory / f"child-{index}"

    def command(self, index: int) -> list[str]:
        workdir = self.workdir(index)
        return _command(self.spec, self.root, self.selected, workdir / "stage.el", workdir / "result.json")

    def tmpdir(self, index: int) -> Path:
        return self.temporary / f"qg-t-{index}"


def _write_status(workdir: Path, status: int | str) -> None:
    staged = workdir / "exit.tmp"
    staged.write_text(json.dumps(status), encoding="utf-8")
    staged.rename(workdir / "exit.json")


def _launch(shards: _Shards, index: int, workers: int) -> subprocess.Popen[bytes] | None:
    workdir = shards.workdir(index)
    workdir.mkdir()
    try:
        temporary = shards.tmpdir(index)
        temporary.mkdir(mode=0o700)
        _stage(workdir, index, workers, shards.ready)
        return subprocess.Popen(
            emacs_scratch_command(tuple(shards.command(index)), workdir),
            cwd=shards.root, stdin=subprocess.DEVNULL,
            env=os.environ | {"TMPDIR": str(temporary)},
        )
    except OSError as error:
        _write_status(workdir, str(error))
        return None


def _selected_worker_count(path: Path, limit: int) -> int | None:
    try:
        workers = load_json(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return None
    if not isinstance(workers, int) or not _count(workers) or not 1 <= workers <= limit:
        raise ValueError(f"expected worker count 1 through {limit}, got {workers!r}")
    return workers


def _record_exits(shards: _Shards, pending: dict[int, subprocess.Popen[bytes]]) -> None:
    for index, process in list(pending.items()):
        status = process.poll()
        if status is not None:
            _write_status(shards.workdir(index), status)
            del pending[index]


def _launch_followers(shards: _Shards, pending: dict[int, subprocess.Popen[bytes]], workers: int) -> None:
    for index in range(1, workers):
        child = _launch(shards, index, workers)
        if child is not None:
            pending[index] = child


def _supervise() -> None:
    raw_spec, root, selected, directory, temporary, limit = json.load(sys.stdin)
    shards = _Shards(ElispTestsSpec(**raw_spec), Path(root), selected, Path(directory), Path(temporary))
    first = _launch(shards, 0, limit)
    if first is None:
        return
    pending = {0: first}
    workers = None
    while pending:
        time.sleep(0.01)
        _record_exits(shards, pending)
        if workers is not None:
            continue
        workers = _selected_worker_count(shards.ready, limit)
        if workers is not None:
            _launch_followers(shards, pending, workers)


def _run_shards(shards: _Shards, limit: int) -> RunResult:
    argv = [sys.executable, "-I", str(Path(__file__).resolve())]
    request = [asdict(shards.spec), str(shards.root), shards.selected, str(shards.directory),
               str(shards.temporary), limit]
    return run(argv, cwd=shards.root, stdin=json.dumps(request).encode("utf-8"),
               limits=RunLimits(budget_seconds=shards.spec.budget_seconds))


def _count(value: object) -> TypeGuard[int]:
    return isinstance(value, int) and not isinstance(value, bool) and value >= 0


def _definition_shape(item: object) -> TypeGuard[dict[str, object]]:
    return isinstance(item, dict) and set(item) == {"symbol", "file", "position", "stop_points", "reached"}


def _definition_names(item: dict[str, object]) -> bool:
    return isinstance(item["symbol"], str) and isinstance(item["file"], str) and bool(item["file"])


def _definition_file(item: dict[str, object], selected: list[str]) -> bool:
    file = item["file"]
    assert isinstance(file, str)
    filename = Path(file)
    if filename.is_absolute() or ".." in filename.parts:
        return False
    return file in selected


def _definition_counts(item: dict[str, object]) -> bool:
    position, stop_points, reached = item["position"], item["stop_points"], item["reached"]
    return (_count(position) and _count(stop_points) and _count(reached)
            and position > 0 and reached <= stop_points)


def _definition(item: object, selected: list[str]) -> bool:
    return (_definition_shape(item) and _definition_names(item)
            and _definition_file(item, selected) and _definition_counts(item))


def _validate_shape(document: object) -> TypeGuard[dict[str, object]]:
    if not isinstance(document, dict):
        raise ValueError("a JSON object")
    keys = {
        "emacs_version", "selected", "passed", "failed", "skipped", "selected_ids",
        "test_results", "definitions",
    }
    if set(document) != keys:
        raise ValueError(f"keys {sorted(keys)}, got {sorted(document)}")
    return True


def _validate_counts(document: dict[str, object]) -> None:
    if not all(_count(document[key]) for key in ("selected", "passed", "failed", "skipped")):
        raise ValueError("non-negative integer test counts")


def _result_keys(row: object, label: str) -> TypeGuard[dict[str, object]]:
    keys = {
        "position", "id", "outcome", "expected", "duration_seconds",
        "worker_pid", "started_at", "ended_at",
    }
    if not isinstance(row, dict) or type(row.get("expected")) is not bool:
        raise ValueError(f"{label}: expected a result row with boolean expectedness")
    if not row["expected"]:
        keys.add("condition")
    if set(row) != keys:
        raise ValueError(f"{label}: expected result keys {sorted(keys)}, got {sorted(row)}")
    return True


def _result_duration(duration: object) -> bool:
    return (isinstance(duration, (int, float)) and type(duration) in (int, float)
            and 0 <= duration <= sys.float_info.max)


def _validate_unexpected_result(row: dict[str, object], label: str) -> None:
    condition = row["condition"]
    if row["outcome"] == "ert-test-skipped" or not isinstance(condition, str) or not condition:
        raise ValueError(f"{label}: invalid unexpected result condition")


def _validate_result(row: object, position: int, name: str) -> TypeGuard[_ErtResult]:
    label = f"ERT selection position {position} ({name!r})"
    if not _result_keys(row, label):
        raise AssertionError("validation returned without a verdict")
    if type(row["position"]) is not int or (row["position"], row["id"]) != (position, name):
        raise ValueError(f"{label}: got position {row['position']!r} and ID {row['id']!r}")
    _validate_result_outcome(row, label)
    return True


def _validate_result_outcome(row: dict[str, object], label: str) -> None:
    outcome = row["outcome"]
    if not isinstance(outcome, str) or outcome not in _ERT_OUTCOMES:
        raise ValueError(f"{label}: invalid native outcome {outcome!r}")
    if not _result_duration(row["duration_seconds"]):
        raise ValueError(f"{label}: invalid duration {row['duration_seconds']!r}")
    if not row["expected"]:
        _validate_unexpected_result(row, label)


def _ert_record(row: _ErtResult) -> test_results.TestRecord:
    try:
        interval = resources.boundary(row["worker_pid"], row["started_at"], row["ended_at"])
    except ValueError as error:
        raise ValueError(f"ERT selection position {row['position']} ({row['id']!r}): {error}") from error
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
    )


def _validate_selected_ids(ids: list[object]) -> TypeGuard[list[str]]:
    seen = set()
    for position, name in enumerate(ids):
        if not isinstance(name, str) or not name or name in seen:
            raise ValueError(f"ERT selection position {position}: invalid or duplicate selected ID {name!r}")
        seen.add(name)
    return True


def _validate_rows(ids: list[str], rows: list[object], positions: range) -> TypeGuard[list[_ErtResult]]:
    for offset, position in enumerate(positions):
        name = ids[position]
        if offset >= len(rows):
            raise ValueError(f"ERT selection position {position} ({name!r}): missing result")
        row = rows[offset]
        _validate_result(row, position, name)
    if len(rows) > len(positions):
        raise ValueError(f"unexpected ERT result beyond {len(positions)} assigned rows: "
                         f"{rows[len(positions)]!r}")
    return True


def _compare_selection(expected: list[str], actual: list[str]) -> None:
    for position, (first, current) in enumerate(zip_longest(expected, actual)):
        if first != current:
            raise ValueError(f"ERT selection differs at position {position}: "
                             f"expected {first!r} from child 0, got {current!r}")


def _validate_result_totals(
    document: dict[str, object], selected: int, rows: list[_ErtResult], translate: ErtTranslator
) -> None:
    counts = test_results.ert_native_counts(test_results.translate(translate, rows))
    native_counts = {key: document[key] for key in counts}
    if (selected, counts) != (document["selected"], native_counts):
        raise ValueError("ERT result counts disagree with native totals: "
                         f"expected selected={selected}, {counts}, "
                         f"got selected={document['selected']}, {native_counts}")


def _validate_results(
    document: dict[str, object],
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
    if not _validate_rows(ids, rows, positions):
        raise AssertionError("validation returned without a verdict")
    _validate_result_totals(document, len(positions), rows, translate)


def _reached(visits: list[int]) -> int:
    return sum(count > 0 for count in visits)


def _valid_visits(item: dict[str, object], visits: object) -> bool:
    return (isinstance(visits, list) and len(visits) == item["stop_points"]
            and all(map(_count, visits)) and _reached(visits) == item["reached"])


def _definition_report(item: object, selected: list[str], workers: int) -> bool:
    if workers == 1 or not isinstance(item, dict):
        return _definition(item, selected)
    fields = item.copy()
    visits = fields.pop("visits", None)
    return _definition(fields, selected) and _valid_visits(fields, visits)


def _validate_definitions(document: dict[str, object], selected: list[str], workers: int) -> None:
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


def _validate_document(
    document: object,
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


def _valid_document(
    document: object,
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


def _error_document(document: object) -> TypeGuard[_ErrorReport]:
    if not isinstance(document, dict) or set(document) != {"error"}:
        return False
    error = document["error"]
    return isinstance(error, str) and bool(error)


def _read_document(path: Path) -> object:
    try:
        return load_json(path.read_text(encoding="utf-8"))
    except (OSError, ValueError, RecursionError) as error:
        raise ValueError(f"a JSON result document, got {error}") from error


def _definition_location(item: _ErtDefinition) -> tuple[str, int, str]:
    return item["file"], item["position"], item["symbol"]


def _definition_signature(item: _ErtDefinition | None) -> tuple[str, int, str, int] | None:
    if item is not None:
        return (*_definition_location(item), item["stop_points"])
    return None


def _sum_definitions(first: list[_ErtDefinition], current: list[_ErtDefinition]) -> None:
    expected = sorted(first, key=_definition_location)
    actual = sorted(current, key=_definition_location)
    for previous, definition in zip_longest(expected, actual):
        before, after = _definition_signature(previous), _definition_signature(definition)
        if before != after:
            raise ValueError("instrumented definitions differ: "
                             f"expected {before!r} from child 0, got {after!r}")
        assert previous is not None and definition is not None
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
                       evidence=TestEvidence(outcome="error"),
                       source=TimedCheck(check=context.check, spec=spec, start=start, prefix=context.prefix))
    return None


def _missing_child_status(child: RunResult, path: Path) -> RunResult:
    if not execution_outcome(child.execution).completed:
        return child
    return replace(child, returncode=None, execution="error",
                   error=f"missing status {path.name}, supervisor exit {child.returncode}")


def _child_status(shards: _Shards, index: int, group: RunResult) -> RunResult:
    path = shards.workdir(index) / "exit.json"
    child = replace(group, argv=tuple(shards.command(index)))
    try:
        status = load_json(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return _missing_child_status(child, path)
    if isinstance(status, str):
        return replace(child, returncode=None, execution="error", error=status)
    if type(status) is not int:
        raise ValueError(f"expected an exit status, got {status!r}")
    return replace(child, returncode=status, execution="signal" if status < 0 else "completed")


class _ChildProcessError(GateError):
    def __init__(self, reason: str, outcome: str = "unsupported") -> None:
        super().__init__(reason)
        self.outcome = outcome


def _require_child_execution(child: RunResult, command: str) -> None:
    execution = execution_outcome(child.execution)
    if execution.budget:
        raise _ChildProcessError("Emacs exceeded its budget", "fail")
    if execution.signal:
        assert child.returncode is not None
        raise _ChildProcessError(f"Emacs terminated by signal {-child.returncode}")
    if execution.error:
        raise _ChildProcessError(f"expected Emacs command {command!r}, got {child.error}")


def _read_child_document(path: Path, child: RunResult, version: str) -> object:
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
    _require_child_execution(child, shards.spec.emacs)
    document = _read_child_document(shards.workdir(identity.index) / "result.json", child, identity.version)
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
        return None, (index, f"result.json: expected a valid result, got {error}", "unsupported", child)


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
    reported_workers = _selected_worker_count(shards.ready, limit)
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
            failures, key=lambda item: (item[3].execution == "budget", item[2] == "fail"),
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
    evidence = shards.directory / "result.json"
    evidence.write_text(json.dumps(document, sort_keys=True, separators=(",", ":"), allow_nan=False),
                        encoding="utf-8")
    reported_version = document["emacs_version"]
    assert isinstance(reported_version, str)
    return test_results.finish_ert(
        context,
        start,
        _child_status(shards, 0, group),
        evidence=test_results.ErtEvidence(
            records=test_results.translate(shards.translate, document["test_results"]),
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


def _run_tests(context: AdapterContext) -> CheckResult:
    """Run the configured suite and return its check result and evidence."""
    sampler = resources.Sampler()
    result = _run_suite(context, sampler)
    return test_results.report_resources(
        context, result, sampler, sharded=True,
    )


def _run_suite(context: AdapterContext, sampler: resources.Sampler) -> CheckResult:
    start = time.monotonic()
    spec = context.check.spec
    assert isinstance(spec, ElispTestsSpec)
    version, failure = probe_version(context, spec.emacs)
    if failure is not None:
        return failure
    assert version is not None
    selected, _classes = select_files(context.config, context.check, context.files, context.classes)
    collision = _suite_collision(context, selected, start)
    if collision is not None:
        return collision
    try:
        limit = default_workers()
    except OSError as error:
        reason = str(error)
        return tests_result(
            reason,
            configuration_error=True,
            evidence=TestEvidence(outcome="error", execution="error", diagnostics=Diagnostics(error=reason)),
            source=TimedCheck(check=context.check, spec=spec, start=start, prefix=context.prefix),
        )
    temporary = temporary_test_directory()
    translate: ErtTranslator = deferred_measurement(context.language_drivers, "suite_translation", "lisp")
    shards = _Shards(spec, context.root, selected, context.evidence_dir, temporary, translate)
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
(defun qg-elisp-probe--source (file root)
  (let ((source (or (locate-file file load-path (append (get-load-suffixes) '("")))
                    (expand-file-name file root))))
    (file-relative-name source root)))

(defun qg-elisp-probe--load-more (root paths origins errors)
  (let ((registered (hash-table-values origins)))
    (dolist (file paths)
      (let ((source (expand-file-name file root)))
        (unless (or (member file registered) (assoc source load-history) (gethash file errors))
          (condition-case failure
              (load source nil t)
            (error (puthash file (error-message-string failure) errors))))))))

(defun qg-elisp-probe--collect (selector origins tests)
  (let ((selected (ert-select-tests selector t)))
    (dolist (test selected)
      (let* ((id (qg-elisp-stage--test-id test))
             (file (gethash id origins)))
        (unless file (error "No defining source file for %s" id))
        (puthash id file tests)))
    selected))

(defun qg-elisp-probe--outcomes (selected outcomes)
  (when selected
    (let* ((stats (ert-run-tests-batch (cons 'member selected)))
           (results (alist-get 'test_results (qg-elisp-stage--test-results stats))))
      (mapc
       (lambda (row)
         (puthash (alist-get 'id row)
                  (cond ((equal (alist-get 'outcome row) "ert-test-skipped") "skipped")
                        ((eq (alist-get 'expected row) :json-false) "failed")
                        (t "passed"))
                  outcomes))
       results))))

(defun qg-elisp-probe (root suite report request)
  (let* ((settings (with-temp-buffer
                     (insert-file-contents request)
                     (json-parse-buffer :array-type 'list)))
         (requested (gethash "tests" settings))
         (excluded (gethash "excluded" settings))
        (origins (make-hash-table :test 'equal))
        (errors (make-hash-table :test 'equal))
        (tests (make-hash-table :test 'equal))
        (outcomes (make-hash-table :test 'equal))
        (paths (and (hash-table-p requested) (delete-dups (hash-table-values requested))))
        (load-file (symbol-function 'load))
        (require-feature (symbol-function 'require))
        (register (symbol-function 'ert-set-test))
        (running nil))
    (cl-labels ((load-source (relative action skipped)
                  (if (and (not running) (member relative excluded) (not (equal relative suite)))
                      skipped
                    (condition-case failure
                        (funcall action)
                      (error
                       (if (and (not running) (member relative paths))
                           (progn
                             (puthash relative (error-message-string failure) errors)
                             (when (equal relative suite)
                               (signal (car failure) (cdr failure)))
                             skipped)
                         (signal (car failure) (cdr failure))))))))
      (cl-letf (((symbol-function 'ert-set-test)
               (lambda (name test)
                 (let ((file (and load-file-name (file-relative-name load-file-name root))))
                   (unless (and paths (not (member file paths)))
                     (when file (puthash (symbol-name name) file origins))
                     (funcall register name test)))))
              ((symbol-function 'load)
               (lambda (file &rest args)
                 (load-source (qg-elisp-probe--source file root)
                              (lambda () (apply load-file file args)) t)))
              ((symbol-function 'require)
               (lambda (feature &optional file noerror)
                 (load-source (qg-elisp-probe--source (or file (symbol-name feature)) root)
                              (lambda () (funcall require-feature feature file noerror)) feature))))
        (condition-case failure
            (qg-elisp-stage--run-tests
             root suite
             (lambda (selector)
               (if paths
                   (progn
                     (qg-elisp-probe--load-more root paths origins errors)
                     (setq running t)
                     (let ((selected (qg-elisp-probe--collect t origins tests)))
                       (qg-elisp-probe--outcomes
                        (cl-remove-if-not
                         (lambda (test)
                           (let ((id (qg-elisp-stage--test-id test)))
                             (equal (gethash id requested) (gethash id tests))))
                         selected)
                        outcomes)))
                 (qg-elisp-probe--collect (or selector t) origins tests))))
          (error
           (unless (and (not running) (gethash suite errors))
             (puthash "<suite startup>" (error-message-string failure) errors))))))
    (unless (hash-table-p requested)
      (qg-elisp-stage--write (expand-file-name "test-files.json" (file-name-directory report))
                             (vconcat (hash-table-values origins))))
    (qg-elisp-stage--write report
                           `((tests . ,tests) (outcomes . ,outcomes)
                             (collection_errors . ,errors)))))
"""

def probe_suite(
    root: Path, spec: object, directory: Path, selection: dict[str, str] | None,
) -> test_results.SuiteEvidence:
    """Read discovered ERT IDs or run a selected subset and return comparable outcome evidence."""
    assert isinstance(spec, ElispTestsSpec)
    report = directory / "result.json"
    stage = directory / "stage.el"
    _stage(directory, 0, 1, report)
    with stage.open("a", encoding="utf-8") as stream:
        stream.write(_SUITE_PROBE)
    request = directory / "request.json"
    manifest = directory / "test-files.json"
    excluded = set()
    if selection is not None and manifest.exists():
        files = array(load_json(manifest.read_text(encoding="utf-8")), manifest.name)
        excluded = {json_field(path, str, manifest.name) for path in files}.difference(selection.values())
    request.write_text(json.dumps({"tests": selection, "excluded": sorted(excluded)}), encoding="utf-8")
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



def _elisp_tests_spec(raw: RawTable, root: Path, path: Path, key: str) -> ParsedSpec:
    return suite_spec(_parse_spec(raw, root, path, key))



ADAPTER = AdapterDescriptor(
    policy.AdapterName.ELISP_TESTS,
    ("suite", "load_path", "emacs", "budget_seconds"),
    _elisp_tests_spec,
    _run_tests,
    budget=spec_budget,
    parse_candidate_inputs=True,
    runs_suite=True,
    layer="no_debt",
)


if __name__ == "__main__":
    _supervise()
