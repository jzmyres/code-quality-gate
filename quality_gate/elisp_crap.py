"""Join Emacs Lisp default or policy decision rules with earlier Edebug evidence."""
from __future__ import annotations

import os
import sys
from .gate_result import CrapRecord, RatchetEvidence
from collections.abc import Callable
from pathlib import Path
from typing import TypedDict, TypeGuard

from . import crap
from .elisp_tests import ElispTestsSpec, lisp_string, ert_temporary_directory, probe_version
from .files import MeasurementUnavailableError, format_class_names, select_files
from .gate_result import (
    AdapterContext,
    CheckResult,
    adapter_selection,
    check_result,
    finish_crap_ratchet,
    ratchet_error,
    ratchet_result,
    tail_diagnostics,
)
from .json_input import load_json
from .languages import ElispCrapSpec as ElispCrapSpec
from .policy import RATCHET_BUDGET_SECONDS, BaselineEntry, GateError, ParsedSpec
from .runner import RunLimits, RunResult, mark_step, run


def parse_spec(
    raw: dict[str, object], root: Path, path: Path, full_key: str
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


def _selection_failure(context: AdapterContext, start: float) -> CheckResult | None:
    """Refuse files whose classes do not also request the test check."""
    selected, _names = select_files(context.config, context.check, context.files, context.classes)
    spec = context.check.spec
    assert isinstance(spec, ElispCrapSpec)
    for name in selected:
        class_def = context.config.classes[context.classes[name]]
        if spec.requires not in class_def.checks:
            message = (f"check {context.check.id}: {name} must also be instrumented by "
                       f"required check {spec.requires}")
            print(f"{context.prefix}: {message}", file=sys.stderr)
            return check_result(context.check, start, "error", execution="error", reason=message,
                                 configuration_error=True)
    return None


def _command(
    emacs: str, root: Path, files: list[str], result: Path, rules: dict[str, tuple[str, ...]],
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
    return [emacs, "-Q", "--batch", "-l", str(helper), "--eval", form]


class Definition(TypedDict):
    """Map a parsed function to its file span and branch complexity."""
    file: str
    name: str
    line: int
    end_line: int
    start: int
    end: int
    cc: int


class EdebugDefinition(TypedDict):
    """Retain the instrumented symbol, position and stop-point counts emitted by ERT."""
    file: str
    symbol: str
    position: int
    stop_points: int
    reached: int


class _DefinitionReport(TypedDict):
    definitions: list[Definition]


class _ErrorReport(TypedDict):
    error: str


def _positive_integer(value: object) -> TypeGuard[int]:
    return isinstance(value, int) and not isinstance(value, bool) and value > 0


def _definition_numbers(item: dict[str, object]) -> bool:
    match item:
        case {
            "line": int(line), "end_line": int(end_line), "start": int(start), "end": int(end), "cc": int(cc),
        }:
            positive = all(_positive_integer(number) for number in (line, end_line, start, end, cc))
            return positive and line <= end_line and start < end
    return False


def _valid_definition(item: object, selected: list[str]) -> TypeGuard[Definition]:
    return (isinstance(item, dict) and set(item) == {"file", "name", "line", "end_line", "start", "end", "cc"}
            and item["file"] in selected and isinstance(item["name"], str) and _definition_numbers(item))


def _error_document(document: object) -> TypeGuard[_ErrorReport]:
    return (isinstance(document, dict) and set(document) == {"error"}
            and isinstance(document["error"], str) and bool(document["error"]))


def _valid_document(document: object, selected: list[str]) -> TypeGuard[_DefinitionReport]:
    return (isinstance(document, dict) and set(document) == {"definitions"}
            and isinstance(document["definitions"], list)
            and all(_valid_definition(item, selected) for item in document["definitions"]))


def _read_result(path: Path, selected: list[str]) -> tuple[list[Definition], str | None]:
    try:
        document = load_json(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, ValueError) as error:
        raise GateError(f"expected a complexity JSON result, got {error}") from error
    if _error_document(document):
        return [], document["error"]
    if _valid_document(document, selected):
        return document["definitions"], None
    raise GateError("expected valid complexity definitions from Emacs")


type _FileKey = tuple[int, int] | str


def _within_span(
    definition: Definition, entry: EdebugDefinition, file_keys: dict[str, _FileKey],
) -> bool:
    position = entry["position"]
    return (file_keys[definition["file"]] == file_keys[entry["file"]]
            and definition["start"] <= position and position < definition["end"])


def _identity(definition: Definition) -> str:
    return f"{definition['file']}:{definition['name']}"


def _duplicates(definitions: list[Definition]) -> list[str]:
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
    root: Path, definitions: list[Definition], evidence: list[EdebugDefinition],
) -> dict[str, _FileKey]:
    names = {item["file"] for rows in (definitions, evidence) for item in rows}
    return {name: _file_key(root, name) for name in names}


def _counts(
    root: Path, definitions: list[Definition], evidence: list[EdebugDefinition],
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


_REPORTING = crap.Reporting("points", "hits", "no Edebug stop point in this definition", line_only=True)


def measure_records(
    root: Path, definitions: list[Definition], evidence: list[EdebugDefinition],
) -> list[crap.Measurement]:
    """Join reader definitions with Edebug evidence, reporting missing or mismatched coverage."""
    return [
        crap.Measurement(
            _identity(definition), definition["file"], definition["line"], definition["end_line"],
            definition["cc"], points, hits, _REPORTING,
        )
        for definition, (points, hits) in zip(definitions, _counts(root, definitions, evidence), strict=True)
    ]


type _ComplexityDriver = Callable[[Path, list[Definition], list[EdebugDefinition]], list[crap.Measurement]]


def _analyse(
    root: Path, definitions: list[Definition], evidence: list[EdebugDefinition],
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


def _failed_measurement(
    context: AdapterContext, start: float, messages: list[str], *,
    measurement: dict[str, object] | None = None,
) -> CheckResult:
    for message in messages:
        print(f"{context.prefix}: {message}", file=sys.stderr)
    diagnostics = tail_diagnostics(messages, argv=None, exit_code=1)
    return ratchet_result(
        context.check,
        start,
        "fail",
        evidence=RatchetEvidence(
            measurement=measurement, diagnostics=diagnostics, reason=diagnostics.output_tail
        ),
    )


def _child_failure(context: AdapterContext, start: float, child: RunResult) -> CheckResult:
    if child.execution == "budget":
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
) -> tuple[list[Definition] | None, CheckResult | None]:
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
) -> tuple[list[Definition] | None, CheckResult | None]:
    spec = context.check.spec
    assert isinstance(spec, ElispCrapSpec)
    required = context.config.checks[spec.requires].spec
    assert isinstance(required, ElispTestsSpec)
    with ert_temporary_directory() as temporary:
        result = Path(temporary) / "result.json"
        mark_step("Emacs complexity command")
        child = run(_command(required.emacs, context.root, selected, result, spec.decision_rules),
                    cwd=context.root, limits=RunLimits(budget_seconds=RATCHET_BUDGET_SECONDS))
        if child.execution != "completed":
            return None, _child_failure(context, start, child)
        return _complexity_document(context, selected, start, child, result)


def definition_identities(root: Path, selected: list[str]) -> list[str]:
    """Index function names in the selected files without executing their definitions."""
    with ert_temporary_directory() as temporary:
        result = Path(temporary) / "result.json"
        child = run(_command("emacs", root, selected, result, {}),
                    cwd=root, limits=RunLimits(budget_seconds=RATCHET_BUDGET_SECONDS))
        if (child.execution, child.returncode) != ("completed", 0):
            reason = f"{child.execution} (exit {child.returncode}) {child.stderr_text.strip()}".rstrip()
            raise GateError(f"Emacs definitions for {', '.join(selected)}: {reason}")
        definitions, decode_error = _read_result(result, selected)
    if decode_error is not None:
        raise GateError(decode_error)
    if failures := _duplicates(definitions):
        raise GateError("\n".join(failures))
    return [_identity(definition) for definition in definitions]


def _edebug_definition(row: object) -> TypeGuard[EdebugDefinition]:
    match row:
        case {"file": str(), "symbol": str(), "position": int(), "stop_points": int(), "reached": int()}:
            return True
    return False


def _edebug_evidence(rows: object) -> TypeGuard[list[EdebugDefinition]]:
    return isinstance(rows, list) and all(_edebug_definition(row) for row in rows)


def _required(
    context: AdapterContext, start: float,
) -> tuple[list[EdebugDefinition] | None, CheckResult | None]:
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
    subjects = []
    for entry in entries:
        candidates = [name for name in context.inventory_files if entry.subject.startswith(f"{name}:")]
        if candidates and max(candidates, key=len) in selected:
            subjects.append(entry.subject)
    return crap.crap_domain(subjects, by_subject=True)


def _finish_scores(
    context: AdapterContext, start: float, selected: list[str], scores: crap.Scores,
) -> CheckResult:
    if scores.failures:
        return _failed_measurement(context, start, scores.failures,
                                   measurement=crap.partial_report(scores.findings))
    return finish_crap_ratchet(
        context.check,
        context.prefix,
        start,
        record=CrapRecord(
            findings=scores.findings,
            domain_for=lambda entries: _domain(context, selected, entries),
            nouns=("functions", "functions"),
            measurement=crap.report(scores.findings),
        ),
    )


def run_crap(context: AdapterContext, *, measure: _ComplexityDriver = measure_records) -> CheckResult:
    """Read complexity once and score it against an earlier Edebug run."""
    spec = context.check.spec
    assert isinstance(spec, ElispCrapSpec)
    required = context.config.checks[spec.requires].spec
    assert isinstance(required, ElispTestsSpec)
    _version, failure = probe_version(context, required.emacs)
    if failure is not None:
        return failure
    return _run_crap(context, measure=measure)


def _run_crap(context: AdapterContext, *, measure: _ComplexityDriver) -> CheckResult:
    _spec, start, selected, names = adapter_selection(context)
    mark_step("Elisp coverage selection")
    failure = _selection_failure(context, start)
    if failure is not None:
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
