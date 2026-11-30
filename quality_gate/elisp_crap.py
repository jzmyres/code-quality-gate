"""Join Emacs Lisp default or policy decision rules with earlier Edebug evidence."""
from __future__ import annotations

import os
import sys
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from . import crap
from .elisp_tests import _lisp_string, _temporary, probe_version
from .files import MeasurementUnavailableError, _class_text, _select_files
from .gate_result import (
    _adapter_selection,
    _check_result,
    _finish_crap_ratchet,
    _ratchet_error,
    _ratchet_result,
    _tail_diagnostics,
)
from .json_input import load_json
from .policy import RATCHET_BUDGET_SECONDS, GateError, ParsedSpec
from .runner import mark_step, run


@dataclass(frozen=True)
class ElispCrapSpec:
    requires: str
    decision_rules: dict[str, tuple[str, ...]]


def _elisp_crap_spec(
    raw: dict[str, Any], root: Path, path: Path, full_key: str
) -> ParsedSpec:
    from .elisp_rules import parse_rules

    rules = parse_rules(raw, path, f"{full_key}.decision_rules")
    return crap._crap_spec(raw, root, path, full_key,
                      lambda requires: ElispCrapSpec(requires, rules), "elisp-edebug/1")


def selection_failure(context: Any, start: float) -> Any:
    """Refuse files whose classes do not also request the test check."""
    selected, _names = _select_files(context.config, context.check, context.files, context.classes)
    required = context.check.spec.requires
    for name in selected:
        class_def = context.config.classes[context.classes[name]]
        if required not in class_def.checks:
            message = (f"check {context.check.id}: {name} must also be instrumented by "
                       f"required check {required}")
            print(f"{context.prefix}: {message}", file=sys.stderr)
            return _check_result(context.check, start, "error", execution="error", reason=message,
                                 configuration_error=True)
    return None


def _command(
    emacs: str, root: Path, files: list[str], result: Path, rules: dict[str, tuple[str, ...]],
) -> list[str]:
    helper = Path(__file__).with_name("elisp") / "qg-elisp-complexity.el"
    names = " ".join(_lisp_string(name) for name in files)
    rule_forms = " ".join(
        f"({family} . ,(mapcar #'intern '({" ".join(_lisp_string(name) for name in values)})))"
        for family, values in rules.items()
    )
    form = (f"(let ((qg-elisp-complexity--rules `({rule_forms}))) "
            f"(qg-elisp-complexity-run {_lisp_string(str(root) + os.sep)} '({names}) "
            f"{_lisp_string(str(result))}))")
    return [emacs, "-Q", "--batch", "-l", str(helper), "--eval", form]


def _definition_shape(item: Any) -> bool:
    return isinstance(item, dict) and set(item) == {"file", "name", "line", "end_line", "start", "end", "cc"}


def _positive_integer(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and value > 0


def _definition_numbers(item: dict[str, Any]) -> bool:
    values = [item[key] for key in ("line", "end_line", "start", "end", "cc")]
    return (all(_positive_integer(value) for value in values)
            and item["line"] <= item["end_line"] and item["start"] < item["end"])


def _valid_definition(item: Any, selected: list[str]) -> bool:
    return (_definition_shape(item) and item["file"] in selected
            and isinstance(item["name"], str) and _definition_numbers(item))


def _error_document(document: Any) -> bool:
    return (isinstance(document, dict) and set(document) == {"error"}
            and isinstance(document["error"], str) and bool(document["error"]))


def _valid_document(document: Any, selected: list[str]) -> bool:
    return (isinstance(document, dict) and set(document) == {"definitions"}
            and isinstance(document["definitions"], list)
            and all(_valid_definition(item, selected) for item in document["definitions"]))


def _read_result(path: Path, selected: list[str]) -> dict[str, Any]:
    try:
        document = load_json(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, ValueError) as error:
        raise GateError(f"expected a complexity JSON result, got {error}") from error
    if _error_document(document):
        return document
    if not _valid_document(document, selected):
        raise GateError("expected valid complexity definitions from Emacs")
    return document


def _within_span(
    definition: dict[str, Any], entry: dict[str, Any], file_keys: dict[str, Any],
) -> bool:
    position = entry["position"]
    return (file_keys[definition["file"]] == file_keys[entry["file"]]
            and definition["start"] <= position and position < definition["end"])


def _identity(definition: dict[str, Any]) -> str:
    return f"{definition['file']}:{definition['name']}"


def _duplicates(definitions: list[dict[str, Any]]) -> list[str]:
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


def _file_key(root: Path, name: str) -> tuple[int, int] | str:
    try:
        stat = (root / name).stat()
    except OSError:
        return name
    return stat.st_dev, stat.st_ino


def _file_keys(
    root: Path, definitions: list[dict[str, Any]], evidence: list[dict[str, Any]],
) -> dict[str, Any]:
    names = {item["file"] for item in definitions + evidence}
    return {name: _file_key(root, name) for name in names}


def _counts(
    root: Path, definitions: list[dict[str, Any]], evidence: list[dict[str, Any]],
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


def _measure(
    root: Path, definitions: list[dict[str, Any]], evidence: list[dict[str, Any]],
) -> list[crap.Measurement]:
    return [
        crap.Measurement(
            _identity(definition), definition["file"], definition["line"], definition["end_line"],
            definition["cc"], points, hits, _REPORTING,
        )
        for definition, (points, hits) in zip(definitions, _counts(root, definitions, evidence), strict=True)
    ]


def _analyse(
    root: Path, definitions: list[dict[str, Any]], evidence: list[dict[str, Any]],
    *, measure: Callable = _measure,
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
    context: Any, start: float, messages: list[str], *, measurement: dict[str, Any] | None = None,
) -> Any:
    for message in messages:
        print(f"{context.prefix}: {message}", file=sys.stderr)
    diagnostics = _tail_diagnostics(messages, argv=None, exit_code=1)
    return _ratchet_result(context.check, start, "fail", diagnostics=diagnostics,
                           reason=diagnostics.output_tail, measurement=measurement)


def _child_failure(context: Any, start: float, child: Any) -> Any:
    if child.execution == "budget":
        reason, outcome = "Emacs complexity command exceeded its budget", "fail"
    else:
        detail = child.error or child.output_tail.decode("utf-8", "replace") or f"exit {child.returncode}"
        reason, outcome = f"Emacs complexity command failed: {detail}", "unsupported"
    print(f"{context.prefix}: {reason}", file=sys.stderr)
    return _ratchet_result(context.check, start, outcome, execution=child.execution,
                           diagnostics=child.diagnostics(), reason=reason)


def _complexity_document(context: Any, selected: list[str], start: float, child: Any, result: Path) -> Any:
    try:
        mark_step("Emacs complexity result")
        document = _read_result(result, selected)
    except GateError as error:
        if child.returncode != 0:
            return None, _child_failure(context, start, child)
        return None, _ratchet_error(context.check, start, context.prefix, error)
    if "error" in document:
        return None, _failed_measurement(context, start, [document["error"]])
    if child.returncode != 0:
        return None, _child_failure(context, start, child)
    return document["definitions"], None


def _complexity(context: Any, selected: list[str], start: float) -> tuple[Any, Any]:
    required = context.config.checks[context.check.spec.requires]
    with _temporary() as temporary:
        result = Path(temporary) / "result.json"
        mark_step("Emacs complexity command")
        child = run(_command(required.spec.emacs, context.root, selected, result,
                             context.check.spec.decision_rules),
                    cwd=context.root, budget_seconds=RATCHET_BUDGET_SECONDS)
        if child.execution != "completed":
            return None, _child_failure(context, start, child)
        return _complexity_document(context, selected, start, child, result)


def definition_identities(root: Path, selected: list[str]) -> list[str]:
    with _temporary() as temporary:
        result = Path(temporary) / "result.json"
        child = run(_command("emacs", root, selected, result, {}),
                    cwd=root, budget_seconds=RATCHET_BUDGET_SECONDS)
        if (child.execution, child.returncode) != ("completed", 0):
            reason = f"{child.execution} (exit {child.returncode}) {child.stderr_text.strip()}".rstrip()
            raise GateError(f"Emacs definitions for {', '.join(selected)}: {reason}")
        document = _read_result(result, selected)
    if "error" in document:
        raise GateError(document["error"])
    definitions = document["definitions"]
    if failures := _duplicates(definitions):
        raise GateError("\n".join(failures))
    return [_identity(definition) for definition in definitions]


def _required(context: Any, start: float) -> tuple[Any, Any]:
    name = context.check.spec.requires
    required = context.prior.get(name)
    if required is None or required.outcome != "pass":
        reason = f"coverage unreliable: {name} did not pass"
    elif required.adapter_data is None:
        reason = f"coverage unreliable: {name} produced no Edebug evidence"
    else:
        return required.adapter_data, None
    print(f"{context.prefix}: {reason}", file=sys.stderr)
    return None, _ratchet_result(context.check, start, "unsupported", reason=reason)


def _domain(context: Any, selected: list[str], entries: list[Any]) -> Any:
    """Use the longest inventory path when paths and subject names can contain colons."""
    mark_step("Elisp measured domain")
    subjects = []
    for entry in entries:
        candidates = [name for name in context.inventory_files if entry.subject.startswith(f"{name}:")]
        if candidates and max(candidates, key=len) in selected:
            subjects.append(entry.subject)
    return crap._crap_domain(subjects, by_subject=True)


def _finish_scores(context: Any, start: float, selected: list[str], scores: crap.Scores) -> Any:
    if scores.failures:
        return _failed_measurement(context, start, scores.failures,
                                   measurement=crap.partial_report(scores.findings))
    return _finish_crap_ratchet(
        context.check,
        scores.findings,
        context.prefix,
        start,
        lambda entries: _domain(context, selected, entries),
        ("functions", "functions"),
        crap.report(scores.findings),
    )


def run_crap(context: Any, *, measure: Callable = _measure) -> Any:
    """Read complexity once and score it against an earlier Edebug run."""
    _version, failure = probe_version(context)
    if failure is not None:
        return failure
    return _run_crap(context, measure=measure)


def _run_crap(context: Any, *, measure: Callable) -> Any:
    _spec, start, selected, names = _adapter_selection(context)
    mark_step("Elisp coverage selection")
    failure = selection_failure(context, start)
    if failure is not None:
        return failure
    mark_step("Edebug evidence validation")
    evidence, failure = _required(context, start)
    if failure is not None:
        return failure
    if not selected:
        return _failed_measurement(context, start, [f"no files selected (classes: {_class_text(names)}); "
                                                     "zero inputs is not a pass"])
    definitions, failure = _complexity(context, selected, start)
    if failure is not None:
        return failure
    mark_step("Elisp attribution")
    scores = _analyse(context.root, definitions, evidence, measure=measure)
    return _finish_scores(context, start, selected, scores)
