"""Join Emacs Lisp decision rules with earlier Edebug evidence."""
from __future__ import annotations

import json
import os
import sys
from collections.abc import Mapping
from dataclasses import replace
from pathlib import Path
from typing import TypedDict, TypeGuard

from . import crap, gate_result
from .adapter_core import (
    Measurement,
    Reporting,
    AdapterContext,
    adapter_selection,
)
from .elisp_rules import DEFAULT_RULES
from .elisp import complexity_command
from .elisp_tests import ert_temporary_directory, lisp_string, probe_version, sum_edebug_definitions
from .files import MeasurementUnavailableError, SourceLanguage
from .gate_result import CheckResult, CheckRun, measurement_payload
from .json_input import JsonObject, load_json
from .policy import RATCHET_BUDGET_SECONDS, GateError
from .run_state import RunState, read_result
from .runner import ExecutionOutcome, RunLimits, RunResult, CheckDeadline, run


def _command(
    root: Path, files: list[str], result: Path, rules: dict[str, tuple[str, ...]],
) -> list[str]:
    names = " ".join(lisp_string(name) for name in files)
    rule_forms = " ".join(
        f"({family} . ,(mapcar #'intern '({" ".join(lisp_string(name) for name in values)})))"
        for family, values in rules.items()
    )
    form = (f"(let ((qg-elisp-complexity--rules `({rule_forms}))) "
            f"(qg-elisp-complexity--run {lisp_string(str(root) + os.sep)} '({names}) "
            f"{lisp_string(str(result))}))")
    return complexity_command(form)


class _Definition(TypedDict):
    """Map a parsed function to its file span and branch complexity."""
    file: str
    name: str | None
    identity: list[str | list[str | int | None]]
    line: int
    end_line: int
    start: int
    end: int
    has_body: bool
    cc: int


_EdebugDefinition = gate_result.EdebugDefinition


class _DefinitionReport(TypedDict):
    definitions: list[_Definition]


class _ErrorReport(TypedDict):
    error: str


def _positive_integer[Value](value: Value) -> TypeGuard[int]:
    return type(value) is int and value > 0


def _definition_numbers(item: JsonObject) -> bool:
    match item:
        case {gate_result.ResultField.LINE: int(line), "end_line": int(end_line),
              "start": int(start), "end": int(end)}:
            numbers = (line, end_line, start, end, item["cc"])
            return all(map(_positive_integer, numbers)) and line <= end_line and start < end
    return False


def _identity_pair[Value](item: Value) -> bool:
    match item:
        case [str() | None, int(occurrence)]:
            return _positive_integer(occurrence)
    return False


def _definition_identity(item: JsonObject, selected: list[str]) -> bool:
    match item:
        case {"file": str(file), "name": str() | None, "identity": [str(), *nested], "has_body": bool()}:
            return file in selected and all(map(_identity_pair, nested))
    return False


def _valid_definition[Value](item: Value, selected: list[str]) -> TypeGuard[_Definition]:
    return (
        isinstance(item, dict)
        and set(item) == _Definition.__required_keys__
        and _definition_identity(item, selected)
        and _definition_numbers(item)
    )


def _error_document[Value](document: Value) -> TypeGuard[_ErrorReport]:
    return (isinstance(document, dict) and set(document) == {"error"}
            and isinstance(document["error"], str) and bool(document["error"]))


def _valid_document[Value](document: Value, selected: list[str]) -> TypeGuard[_DefinitionReport]:
    return (isinstance(document, dict) and set(document) == {"definitions"}
            and isinstance(document["definitions"], list)
            and all(_valid_definition(item, selected) for item in document["definitions"]))


def _read_result(path: Path, selected: list[str]) -> tuple[list[_Definition], str | None]:
    try:
        document = read_result(path, load_json)
    except (OSError, UnicodeError, ValueError) as error:
        raise GateError(f"expected a complexity JSON result, got {error}") from error
    if _error_document(document):
        return [], document["error"]
    if _valid_document(document, selected):
        return document["definitions"], None
    raise GateError("expected valid complexity definitions from Emacs")


type _FileKey = tuple[int, int] | str


def _identity(definition: _Definition) -> str:
    identity = definition["identity"]
    name = identity[0]
    assert isinstance(name, str)
    if len(identity) != 1 or name.startswith("["):
        name = json.dumps(identity, ensure_ascii=True, separators=(",", ":")).replace(":", "\\u003a")
    return f"{definition['file']}:{name}"


def _duplicates(definitions: list[_Definition]) -> list[str]:
    lines: dict[str, int] = {}
    failures = []
    for definition in definitions:
        identity = _identity(definition)
        line = definition["line"]
        if identity in lines:
            failures.append(f"duplicate function identity {identity}: {definition['file']}:{lines[identity]} "
                            f"and {definition['file']}:{line}")
        else:
            lines[identity] = line
    return failures


def _file_key(root: Path, name: str) -> _FileKey:
    try:
        stat = (root / name).stat()
    except OSError:
        return name
    return stat.st_dev, stat.st_ino


def _file_keys(
    root: Path, definitions: list[_Definition], evidence: list[_EdebugDefinition],
) -> dict[str, _FileKey]:
    names = {item["file"] for rows in (definitions, evidence) for item in rows}
    return {name: _file_key(root, name) for name in names}


def _within_span(
    definition: _Definition, entry: _EdebugDefinition, file_keys: dict[str, _FileKey],
) -> bool:
    position = entry["position"]
    return (file_keys[definition["file"]] == file_keys[entry["file"]]
            and definition["start"] <= position and position < definition["end"])


def _point_counts(entry: _EdebugDefinition, owner: _Definition) -> tuple[int, int]:
    if entry["stop_points"] or not owner["has_body"]:
        return entry["stop_points"], entry["reached"]
    return 1, int(entry["entered"])


def _trace_owners(
    entry: _EdebugDefinition, definitions: list[_Definition], file_keys: dict[str, _FileKey],
) -> list[int]:
    return [
        index for index, definition in enumerate(definitions)
        if _within_span(definition, entry, file_keys)
    ]


def _counts(
    root: Path, definitions: list[_Definition], evidence: list[_EdebugDefinition],
) -> tuple[list[list[int]], dict[int, int]]:
    file_keys = _file_keys(root, definitions, evidence)
    counts = [[0, 0] for _ in definitions]
    own_hits: dict[int, int] = {}
    for entry in evidence:
        containing = _trace_owners(entry, definitions, file_keys)
        if not containing:
            continue
        owner = containing[-1]
        points, hits = _point_counts(entry, definitions[owner])
        own_hits[owner] = own_hits.get(owner, 0) + hits
        for index in containing:
            counts[index][0] += points
            counts[index][1] += hits
    return counts, own_hits


_REPORTING = Reporting(
    crap.POINTS,
    crap.HITS,
    "no Edebug stop point in this definition",
    line_only=True,
)


def _measure_records(
    root: Path, definitions: list[_Definition], evidence: list[_EdebugDefinition],
) -> list[Measurement]:
    """Join reader definitions with Edebug evidence, reporting missing or mismatched coverage."""
    counts, own_hits = _counts(root, definitions, evidence)
    return [
        Measurement(
            _identity(definition), definition["file"], definition["line"], definition["end_line"],
            definition["cc"], points if index in own_hits else 0, hits, _REPORTING,
            own_hits=own_hits.get(index),
        )
        for index, (definition, (points, hits)) in enumerate(zip(definitions, counts, strict=True))
    ]


def _analyse(
    root: Path, definitions: list[_Definition], evidence: list[_EdebugDefinition],
) -> crap.Scores:
    failures = _duplicates(definitions)
    if failures:
        return crap.Scores([], failures)
    try:
        records = _measure_records(root, definitions, evidence)
    except MeasurementUnavailableError as error:
        return crap.Scores([], [str(error)])
    return crap.score(records)


def _is_private_name(name: str) -> bool:
    return "--" in name


def _child_failure(run: CheckRun, child: RunResult) -> CheckResult:
    if ExecutionOutcome.from_execution(child.execution).budget:
        reason, outcome = "Emacs complexity command exceeded its budget", "fail"
    else:
        detail = child.error or child.output_tail.decode("utf-8", "replace") or f"exit {child.returncode}"
        reason, outcome = f"Emacs complexity command failed: {detail}", "unsupported"
    print(f"{run.prefix}: {reason}", file=sys.stderr)
    return run.measured(outcome, execution=child.execution, diagnostics=child.diagnostics(), reason=reason)


def _complexity(
    check_run: CheckRun, root: Path, selected: list[str],
) -> tuple[list[_Definition] | None, CheckResult | None]:
    with ert_temporary_directory() as temporary:
        result = RunState(Path(temporary)).result
        CheckDeadline.mark("Emacs complexity command")
        child = run(_command(root, selected, result, DEFAULT_RULES),
                    cwd=root, limits=RunLimits(budget_seconds=RATCHET_BUDGET_SECONDS))
        if child.execution != ExecutionOutcome.COMPLETED:
            return None, _child_failure(check_run, child)
        try:
            CheckDeadline.mark("Emacs complexity result")
            definitions, reason = _read_result(result, selected)
        except GateError as error:
            if child.returncode != 0:
                return None, _child_failure(check_run, child)
            return None, check_run.failed(error)
        if reason is not None:
            return None, check_run.rejected([reason])
        if child.returncode != 0:
            return None, _child_failure(check_run, child)
        return definitions, None


def definition_identities(root: Path, selected: list[str]) -> list[str]:
    """Index function names in the selected files without executing their definitions."""
    with ert_temporary_directory() as temporary:
        result = RunState(Path(temporary)).result
        child = run(_command(root, selected, result, {}),
                    cwd=root, limits=RunLimits(budget_seconds=RATCHET_BUDGET_SECONDS))
        if (child.execution, child.returncode) != (ExecutionOutcome.COMPLETED, 0):
            reason = f"{child.execution} (exit {child.returncode}) {child.stderr_text.strip()}".rstrip()
            raise GateError(f"Emacs definitions for {', '.join(selected)}: {reason}")
        definitions, decode_error = _read_result(result, selected)
    if decode_error is not None:
        raise GateError(decode_error)
    if failures := _duplicates(definitions):
        raise GateError("\n".join(failures))
    return [_identity(definition) for definition in definitions]


def _valid_visits[Value](value: Value, points: int) -> bool:
    return (
        isinstance(value, list)
        and len(value) == points
        and all(type(count) is int and count >= 0 for count in value)
    )


def _edebug_evidence[Value](rows: Value) -> TypeGuard[list[_EdebugDefinition]]:
    if not isinstance(rows, list):
        return False
    for row in rows:
        match row:
            case {
                "file": str(), "symbol": str(), "position": int(), "stop_points": int(points),
                "reached": int(), "entered": bool(),
            }:
                if "visits" not in row or _valid_visits(row["visits"], points):
                    continue
        return False
    return True


def _has_edebug_evidence(context: AdapterContext) -> bool:
    suites = [context.prior.get(name) for name in context.check.required]
    return all(
        suite is not None and suite.outcome == gate_result.CheckOutcome.PASS
        and suite.adapter_data is not None
        for suite in suites
    )


def _merge_edebug_suites(
    collected: list[list[_EdebugDefinition]],
) -> tuple[list[_EdebugDefinition] | None, str | None]:
    if len(collected) == 1:
        return collected[0], None
    copied: list[_EdebugDefinition] = []
    for row in collected[0]:
        entry: _EdebugDefinition = {
            "file": row["file"], "symbol": row["symbol"], "position": row["position"],
            "stop_points": row["stop_points"], "reached": row["reached"], "entered": row["entered"],
        }
        if "visits" in row:
            entry["visits"] = list(row["visits"])
        copied.append(entry)
    try:
        for group in collected[1:]:
            sum_edebug_definitions(copied, group)
    except ValueError as error:
        return None, f"coverage unreliable: {error}"
    return copied, None


def _collect_edebug(
    prior: Mapping[str, CheckResult], requires: tuple[str, ...],
) -> tuple[list[list[_EdebugDefinition]] | None, str | None]:
    if problem := crap.unreliable_suite(prior, requires):
        return None, problem
    collected: list[list[_EdebugDefinition]] = []
    for name in requires:
        evidence = prior[name].adapter_data
        if evidence is None:
            return None, f"coverage unreliable: {name} produced no Edebug evidence"
        if not _edebug_evidence(evidence):
            return None, f"coverage unreliable: {name} produced invalid Edebug evidence"
        collected.append(evidence)
    return collected, None


def _required(
    context: AdapterContext, check_run: CheckRun,
) -> tuple[list[_EdebugDefinition] | None, CheckResult | None]:
    collected, problem = _collect_edebug(context.prior, context.check.required)
    if collected is not None:
        merged, problem = _merge_edebug_suites(collected)
        if merged is not None:
            return merged, None
    assert problem is not None
    print(f"{context.prefix}: {problem}", file=sys.stderr)
    return None, check_run.measured("unsupported", reason=problem)


def _run_elisp_crap(context: AdapterContext) -> CheckResult:
    """Read complexity once and score it against an earlier Edebug run."""
    _version, failure = probe_version(context)
    if failure is not None:
        return failure
    return _run_crap(context)


def _run_crap(context: AdapterContext) -> CheckResult:
    _, check_run, selected, _names = adapter_selection(context)
    CheckDeadline.mark("Elisp coverage selection")
    if failure := crap.instrumentation_failure(context, check_run, selected):
        return failure
    CheckDeadline.mark("Edebug evidence validation")
    evidence, failure = _required(context, check_run)
    if failure is not None:
        return failure
    assert evidence is not None
    definitions, failure = _complexity(check_run, context.root, selected)
    if failure is not None:
        return failure
    assert definitions is not None
    CheckDeadline.mark("Elisp attribution")
    scores = _analyse(context.root, definitions, evidence)
    report = crap.partial_report if scores.failures else crap.report
    return crap.judge_scores(
        check_run, scores, ("functions", "functions"),
        measurement_payload(report(scores.findings, _is_private_name)),
    )


DRIVER = replace(
    crap.ADAPTER,
    run=_run_elisp_crap,
    requires_suite_coverage=SourceLanguage.LISP,
    metric_version=lambda _suite: "elisp-edebug/1",
    can_skip_empty_selection=_has_edebug_evidence,
)
