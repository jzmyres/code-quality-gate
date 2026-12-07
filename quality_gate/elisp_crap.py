"""Join Emacs Lisp default or policy decision rules with earlier Edebug evidence."""
from __future__ import annotations

import os
import sys
from collections.abc import Callable
from pathlib import Path
from typing import TypedDict, TypeGuard

from . import crap, gate_result, policy
from .adapter_core import (
    Measurement,
    Reporting,
    AdapterContext,
    AdapterDescriptor,
    ProfileRule,
    adapter_selection,
    deferred_measurement,
)
from .elisp_tests import BATCH_PREFIX, ert_temporary_directory, lisp_string, probe_version
from .files import MeasurementUnavailableError, format_class_names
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
from .json_input import JsonObject, load_json
from .languages import ElispCrapSpec as ElispCrapSpec
from .policy import RATCHET_BUDGET_SECONDS, BaselineEntry, GateError, ParsedSpec, RawTable, SubjectPathRule
from .run_state import RunState, read_result
from .runner import COMPLETED, RunLimits, RunResult, execution_outcome, mark_step, run


def _parse_spec(
    raw: RawTable, root: Path, path: Path, full_key: str
) -> ParsedSpec:
    """Read the ERT prerequisite and baseline for the Emacs complexity metric."""
    from .elisp_rules import parse_rules

    rules = parse_rules(raw, path, f"{full_key}.decision_rules")
    return crap.crap_spec(
        raw,
        root,
        path,
        full_key,
        metric=crap.CrapMetric(
            spec_type=lambda requires: ElispCrapSpec(requires, rules), version="elisp-edebug/1"
        ),
    )


def _command(
    root: Path, files: list[str], result: Path, rules: dict[str, tuple[str, ...]],
) -> list[str]:
    helper = Path(__file__).with_name("elisp") / "qg-elisp-complexity.el"
    names = " ".join(lisp_string(name) for name in files)
    rule_forms = " ".join(
        f"({family} . ,(mapcar #'intern '({" ".join(lisp_string(name) for name in values)})))"
        for family, values in rules.items()
    )
    form = (f"(let ((qg-elisp-complexity--rules `({rule_forms}))) "
            f"(qg-elisp-complexity-run {lisp_string(str(root) + os.sep)} '({names}) "
            f"{lisp_string(str(result))}))")
    return [*BATCH_PREFIX, "-l", str(helper), "--eval", form]


class _Definition(TypedDict):
    """Map a parsed function to its file span and branch complexity."""
    file: str
    name: str
    line: int
    end_line: int
    start: int
    end: int
    cc: int


class _EdebugDefinition(TypedDict):
    """Retain the instrumented symbol, position and stop-point counts emitted by ERT."""
    file: str
    symbol: str
    position: int
    stop_points: int
    reached: int


class _DefinitionReport(TypedDict):
    definitions: list[_Definition]


class _ErrorReport(TypedDict):
    error: str


def _positive_integer[Value](value: Value) -> TypeGuard[int]:
    return type(value) is int and value > 0


def _definition_numbers(item: JsonObject) -> bool:
    match item:
        case {gate_result.LINE_FIELD: int(line), "end_line": int(end_line),
              "start": int(start), "end": int(end)}:
            numbers = (line, end_line, start, end, item["cc"])
            positive = all(map(_positive_integer, numbers))
            return positive and line <= end_line and start < end
    return False


def _valid_definition[Value](item: Value, selected: list[str]) -> TypeGuard[_Definition]:
    return (isinstance(item, dict) and set(item) == _Definition.__required_keys__
            and item["file"] in selected and isinstance(item["name"], str) and _definition_numbers(item))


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


def _within_span(
    definition: _Definition, entry: _EdebugDefinition, file_keys: dict[str, _FileKey],
) -> bool:
    position = entry["position"]
    return (file_keys[definition["file"]] == file_keys[entry["file"]]
            and definition["start"] <= position and position < definition["end"])


def _identity(definition: _Definition) -> str:
    return f"{definition['file']}:{definition['name']}"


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


def _counts(
    root: Path, definitions: list[_Definition], evidence: list[_EdebugDefinition],
) -> list[list[int]]:
    file_keys = _file_keys(root, definitions, evidence)
    counts = [[0, 0] for _ in definitions]
    for entry in evidence:
        for index, definition in enumerate(definitions):
            if _within_span(definition, entry, file_keys):
                counts[index][0] += entry["stop_points"]
                counts[index][1] += entry["reached"]
                break
    return counts


_REPORTING = Reporting(
    crap.POINTS,
    crap.HITS,
    "no Edebug stop point in this definition",
    line_only=True,
)


def measure_records(
    root: Path, definitions: list[_Definition], evidence: list[_EdebugDefinition],
) -> list[Measurement]:
    """Join reader definitions with Edebug evidence, reporting missing or mismatched coverage."""
    return [
        Measurement(
            _identity(definition), definition["file"], definition["line"], definition["end_line"],
            definition["cc"], points, hits, _REPORTING,
        )
        for definition, (points, hits) in zip(definitions, _counts(root, definitions, evidence), strict=True)
    ]


type _ComplexityDriver = Callable[[Path, list[_Definition], list[_EdebugDefinition]], list[Measurement]]


def _analyse(
    root: Path, definitions: list[_Definition], evidence: list[_EdebugDefinition],
    *, measure: _ComplexityDriver = measure_records,
) -> crap.Scores:
    failures = _duplicates(definitions)
    if failures:
        return crap.Scores([], failures)
    try:
        records = crap.measure(measure, root, definitions, evidence)
    except MeasurementUnavailableError as error:
        return crap.Scores([], [str(error)])
    return crap.score(records)


def _is_private_name(name: str) -> bool:
    return "--" in name


def _failed_measurement(
    context: AdapterContext, start: float, messages: list[str], *,
    scores: crap.Scores | None = None,
) -> CheckResult:
    for message in messages:
        print(f"{context.prefix}: {message}", file=sys.stderr)
    diagnostics = tail_diagnostics(messages, argv=None, exit_code=1)
    measurement = crap.partial_report(scores.findings, _is_private_name) if scores is not None else None
    return ratchet_result(
        context.check,
        start,
        "fail",
        evidence=RatchetEvidence(
            measurement=measurement_payload(measurement),
            diagnostics=diagnostics,
            reason=diagnostics.output_tail,
        ),
    )


def _child_failure(context: AdapterContext, start: float, child: RunResult) -> CheckResult:
    if execution_outcome(child.execution).budget:
        reason, outcome = "Emacs complexity command exceeded its budget", "fail"
    else:
        detail = child.error or child.output_tail.decode("utf-8", "replace") or f"exit {child.returncode}"
        reason, outcome = f"Emacs complexity command failed: {detail}", "unsupported"
    print(f"{context.prefix}: {reason}", file=sys.stderr)
    return ratchet_result(
        context.check,
        start,
        outcome,
        evidence=RatchetEvidence(execution=child.execution, diagnostics=child.diagnostics(), reason=reason),
    )


def _complexity_document(
    context: AdapterContext, selected: list[str], start: float, child: RunResult, result: Path,
) -> tuple[list[_Definition] | None, CheckResult | None]:
    try:
        mark_step("Emacs complexity result")
        definitions, reason = _read_result(result, selected)
    except GateError as error:
        if child.returncode != 0:
            return None, _child_failure(context, start, child)
        return None, ratchet_error(context.check, start, context.prefix, error)
    if reason is not None:
        return None, _failed_measurement(context, start, [reason])
    if child.returncode != 0:
        return None, _child_failure(context, start, child)
    return definitions, None


def _complexity(
    context: AdapterContext, selected: list[str], start: float,
) -> tuple[list[_Definition] | None, CheckResult | None]:
    spec = context.check.spec
    assert isinstance(spec, ElispCrapSpec)
    with ert_temporary_directory() as temporary:
        result = RunState(Path(temporary)).result
        mark_step("Emacs complexity command")
        child = run(_command(context.root, selected, result, spec.decision_rules),
                    cwd=context.root, limits=RunLimits(budget_seconds=RATCHET_BUDGET_SECONDS))
        if child.execution != COMPLETED:
            return None, _child_failure(context, start, child)
        return _complexity_document(context, selected, start, child, result)


def definition_identities(root: Path, selected: list[str]) -> list[str]:
    """Index function names in the selected files without executing their definitions."""
    with ert_temporary_directory() as temporary:
        result = RunState(Path(temporary)).result
        child = run(_command(root, selected, result, {}),
                    cwd=root, limits=RunLimits(budget_seconds=RATCHET_BUDGET_SECONDS))
        if (child.execution, child.returncode) != (COMPLETED, 0):
            reason = f"{child.execution} (exit {child.returncode}) {child.stderr_text.strip()}".rstrip()
            raise GateError(f"Emacs definitions for {', '.join(selected)}: {reason}")
        definitions, decode_error = _read_result(result, selected)
    if decode_error is not None:
        raise GateError(decode_error)
    if failures := _duplicates(definitions):
        raise GateError("\n".join(failures))
    return [_identity(definition) for definition in definitions]


def _edebug_definition[Value](row: Value) -> TypeGuard[_EdebugDefinition]:
    match row:
        case {"file": str(), "symbol": str(), "position": int(), "stop_points": int(), "reached": int()}:
            return True
    return False


def _edebug_evidence[Value](rows: Value) -> TypeGuard[list[_EdebugDefinition]]:
    return isinstance(rows, list) and all(_edebug_definition(row) for row in rows)


def _has_edebug_evidence(context: AdapterContext) -> bool:
    spec = context.check.spec
    assert isinstance(spec, ElispCrapSpec)
    suite = context.prior.get(spec.requires)
    return suite is not None and suite.outcome == gate_result.PASS and suite.adapter_data is not None


def _required(
    context: AdapterContext, start: float,
) -> tuple[list[_EdebugDefinition] | None, CheckResult | None]:
    spec = context.check.spec
    assert isinstance(spec, ElispCrapSpec)
    name = spec.requires
    required = context.prior.get(name)
    if required is None or required.outcome != "pass":
        reason = f"coverage unreliable: {name} did not pass"
    elif required.adapter_data is None:
        reason = f"coverage unreliable: {name} produced no Edebug evidence"
    else:
        definitions = required.adapter_data
        if _edebug_evidence(definitions):
            return definitions, None
        reason = f"coverage unreliable: {name} produced invalid Edebug evidence"
    print(f"{context.prefix}: {reason}", file=sys.stderr)
    return None, ratchet_result(context.check,
                     start,
                     "unsupported",
                     evidence=RatchetEvidence(reason=reason))


def _domain(context: AdapterContext, selected: list[str], entries: list[BaselineEntry]) -> crap.Domain:
    """Use the longest inventory path when paths and subject names can contain colons."""
    mark_step("Elisp measured domain")
    return crap.named_subject_domain(context.inventory_files, selected, entries)


def _finish_scores(
    context: AdapterContext, start: float, selected: list[str], scores: crap.Scores,
) -> CheckResult:
    if scores.failures:
        return _failed_measurement(context, start, scores.failures, scores=scores)
    return finish_crap_ratchet(
        context.check,
        context.prefix,
        start,
        record=CrapRecord(
            findings=scores.findings,
            domain_for=lambda entries: _domain(context, selected, entries),
            nouns=("functions", "functions"),
            measurement=measurement_payload(crap.report(scores.findings, _is_private_name)),
        ),
    )


def _run_elisp_crap(context: AdapterContext) -> CheckResult:
    """Read complexity once and score it against an earlier Edebug run."""
    measure: _ComplexityDriver = deferred_measurement(context.language_drivers, "crap", "lisp")
    _version, failure = probe_version(context)
    if failure is not None:
        return failure
    return _run_crap(context, measure=measure)


def _run_crap(context: AdapterContext, *, measure: _ComplexityDriver) -> CheckResult:
    spec, start, selected, names = adapter_selection(context)
    assert isinstance(spec, ElispCrapSpec)
    mark_step("Elisp coverage selection")
    if failure := crap.instrumentation_failure(context, start, selected, spec.requires):
        return failure
    mark_step("Edebug evidence validation")
    evidence, failure = _required(context, start)
    if failure is not None:
        return failure
    assert evidence is not None
    if not selected:
        return _failed_measurement(
            context,
            start,
            [f"no files selected (classes: {format_class_names(names)}); zero inputs is not a pass"],
        )
    definitions, failure = _complexity(context, selected, start)
    if failure is not None:
        return failure
    assert definitions is not None
    mark_step("Elisp attribution")
    scores = _analyse(context.root, definitions, evidence, measure=measure)
    return _finish_scores(context, start, selected, scores)



ADAPTER = AdapterDescriptor(
    "elisp_crap",
    ("requires", "threshold", "baseline", "decision_rules"),
    _parse_spec,
    _run_elisp_crap,
    location_coverage="complete",
    display=crap.display,
    requires_adapter="tests",
    requires_suite_coverage="lisp",
    runs_suite=True,
    measures="tree",
    profile_rule=ProfileRule(
        6, "crap", "lisp", required=True, coverage_priority=6,
        threshold_reason="owner 2026-11-14: CRAP at most 6, with no baselines",
    ),
    layer=policy.DETAIL_LAYER,
    map_fields=MAP_CRAP_FIELDS,
    subject_path_rule=SubjectPathRule.EXISTING_FILE_PREFIX,
    reports_function_measurements=True,
    coverage_scored_functions=True,
    can_skip_empty_selection=_has_edebug_evidence,
)
