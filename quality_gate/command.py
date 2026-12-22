"""Configure and run command checks, including tool and file expansion."""
from __future__ import annotations

import re
import sys
import time
from collections.abc import Sequence
from dataclasses import dataclass, replace
from functools import partial
from pathlib import Path
from typing import Final, TypedDict, Unpack

from . import output_patterns
from .guidance import AdapterGuidance
from .adapter_core import (
    AdapterContext, AdapterDescriptor, ProfileRule, spec_budget, adapter_selection, CatalogRule,
)
from .files import select_files
from .gate_result import CheckOutcome, CheckResult, CheckRun, FindingDocument, ResultField
from .languages import MutationSuite
from .policy import CheckDef, ParsedSpec, PolicyTable, RULE_FIELD, RawTable, UnsupportedError, UsageError
from .runner import (
    ExecutionOutcome, Diagnostics, RunLimits, RunResult, Workers, CheckDeadline, Scratch,
    explicit_environment, run,
)
from .tools import tool_binary

_DEFAULT_BUDGET_SECONDS = 600
_EXIT_RULE = "exit-status"
_OUTPUT_RULE = "output-mismatch"
_NO_TEST_RULE = "no-test-executed"
_LEFTOVER_RULE = "leftover"


@dataclass(frozen=True)
class CommandSpec:
    """Carry the command template, time budget and compiled predicates used to judge its output."""
    run: tuple[str, ...]
    budget_seconds: int
    must_match: str | None
    must_match_pattern: re.Pattern[str] | None
    tests_pattern: str | None = None
    tests_pattern_re: re.Pattern[str] | None = None
    skipped_pattern: str | None = None
    skipped_pattern_re: re.Pattern[str] | None = None


def _parse_spec(
    raw: RawTable, root: Path, path: Path, full_key: str
) -> ParsedSpec:
    """Validate the argument template and compile output patterns with their policy locations."""
    table = PolicyTable(raw, path, full_key)
    run = table.argv()
    budget = table.budget_seconds(_DEFAULT_BUDGET_SECONDS)
    must_match: str | None = None
    pattern: re.Pattern[str] | None = None
    if "must_match" in raw:
        must_match = table.string("must_match")
        try:
            pattern = re.compile(must_match)
        except re.error as error:
            raise table.error("must_match", "a valid regular expression", str(error)) from error
    tests_text, tests_re, skipped_text, skipped_re = output_patterns.test_patterns(table)
    spec = CommandSpec(
        run,
        budget,
        must_match,
        pattern,
        tests_text,
        tests_re,
        skipped_text,
        skipped_re,
    )
    evidence = ("tests",) if spec.tests_pattern is not None else ("static",)
    return ParsedSpec(spec, "command-exit/1", evidence)


def _is_files_argument(argument: str) -> bool:
    """Identify the standalone token that expands into selected repository paths."""
    return argument == "{files}"


def _uses_file_selection(context: AdapterContext) -> bool:
    spec = context.check.spec
    assert isinstance(spec, CommandSpec)
    return any(map(_is_files_argument, spec.run))


_TOOL_ARGUMENT = re.compile(r"\{tool:(?P<name>[^{}]+)\}")
_OUTCOME_FIELD: Final = "outcome"
_TEST_COUNT = "tests"


def _expand_argument(argument: str, file_arguments: list[str]) -> tuple[list[str], str | None]:
    if _is_files_argument(argument):
        return file_arguments, None
    match = _TOOL_ARGUMENT.fullmatch(argument)
    if match is None:
        return [argument], None
    try:
        return [str(tool_binary(match.group("name")))], None
    except UnsupportedError as error:
        return [], str(error)


def _expand_run(
    spec: CommandSpec, files: list[str]
) -> tuple[list[str], str | None]:
    file_arguments = [f"./{name}" if name.startswith("-") else name for name in files]
    expanded: list[str] = []
    for argument in PolicyTable.expand_workers(spec.run, Workers.default):
        parts, unsupported = _expand_argument(argument, file_arguments)
        if unsupported is not None:
            return [], unsupported
        expanded.extend(parts)
    return expanded, None


def mutation_suite(context: AdapterContext, check: CheckDef) -> MutationSuite:
    """Use the command check's expansion and test summary in each mutation copy."""
    spec = check.spec
    assert isinstance(spec, CommandSpec)
    selected, _names = select_files(
        context.config, check, context.inventory_files, context.classes, context.language_drivers,
    )
    argv, unsupported = _expand_run(spec, selected)
    if unsupported is not None:
        raise UnsupportedError(unsupported)
    tests = tuple(path for path in selected if path in context.test_paths)
    return MutationSuite(tuple(argv), tests or (check.id,), verify=partial(_mutation_reason, spec))


def _mutation_reason(spec: CommandSpec, result: RunResult, remaining: float) -> str | None:
    ran, skipped, error = output_patterns.match_summary(
        spec, result, remaining, must_match=spec.must_match,
    )
    if error is not None:
        return error
    assert ran is not None and skipped is not None
    return output_patterns.completed_tests_reason(ran, skipped)


_TestCounts = TypedDict("_TestCounts", {
    "measurement": dict[str, int],
    "tests_ran": int,
    "tests_skipped": int,
}, total=False)


class _FailureFields(_TestCounts, total=False):
    outcome: str
    execution: str
    diagnostics: Diagnostics
    combined: str
    rule: str


def _command_failure(check_run: CheckRun, reason: str, **fields: Unpack[_FailureFields]) -> CheckResult:
    findings: list[FindingDocument] = []
    if "rule" in fields:
        rule = f"{ADAPTER.name}/{fields['rule']}"
        check_run = replace(check_run, prefix=f"{check_run.prefix}: {rule}")
        findings.append({
            ResultField.SUBJECT: "check", RULE_FIELD: rule, "message": reason, ResultField.BLOCKING: True,
        })
    result = check_run.stopped(
        reason, outcome=fields.get(_OUTCOME_FIELD, CheckOutcome.FAIL),
        execution=fields.get("execution", ExecutionOutcome.COMPLETED),
        diagnostics=fields["diagnostics"], measurement=fields.get("measurement"), findings=findings,
        tests_ran=fields.get("tests_ran"), tests_skipped=fields.get("tests_skipped"),
    )
    if combined := fields.get("combined", "").rstrip():
        print(combined, file=sys.stderr)
    return result


def _termination_failure(
    result: RunResult,
    diagnostics: Diagnostics,
    *,
    check_run: CheckRun,
) -> CheckResult | None:
    combined = result.combined_text
    outcome = ExecutionOutcome.from_execution(result.execution)
    if outcome.error:
        return _command_failure(
            check_run,
            result.error or "cannot run command",
            outcome=ExecutionOutcome.RUN_ERROR,
            execution=outcome.name,
            diagnostics=diagnostics,
        )
    if outcome.budget:
        return _command_failure(
            check_run,
            f"command exceeded its {check_run.budget_seconds} second budget",
            execution=outcome.name,
            diagnostics=diagnostics,
            combined=combined,
        )
    if outcome.signal:
        assert result.returncode is not None
        return _command_failure(
            check_run,
            f"command terminated by signal {-result.returncode}",
            execution=outcome.name,
            diagnostics=diagnostics,
            combined=combined,
        )
    if result.returncode != 0:
        return _command_failure(
            check_run,
            f"command exited {result.returncode}",
            rule=_EXIT_RULE,
            diagnostics=diagnostics,
            combined=combined,
        )
    return None


def _pattern_failure(
    diagnostics: Diagnostics,
    evaluation: RunResult | None,
    *,
    check_run: CheckRun,
) -> CheckResult:
    if evaluation is not None and ExecutionOutcome.from_execution(evaluation.execution).budget:
        return _command_failure(
            check_run,
            "output matching exceeded the remaining budget",
            execution=evaluation.execution,
            diagnostics=diagnostics,
        )
    return _command_failure(
        check_run,
        "output matching failed",
        outcome=ExecutionOutcome.RUN_ERROR,
        execution=ExecutionOutcome.RUN_ERROR,
        diagnostics=diagnostics,
    )


def _command_test_fields(
    matches: output_patterns.PatternMatches,
    diagnostics: Diagnostics,
    result: RunResult,
    *,
    spec: CommandSpec,
    check_run: CheckRun,
) -> tuple[_TestCounts, CheckResult | None]:
    if spec.tests_pattern_re is None:
        return {}, None
    CheckDeadline.mark("test count analysis")
    ran, skipped, count_error = output_patterns.summarize_matches(
        spec, matches.get(_TEST_COUNT, []), matches.get("skipped", []),
    )
    if count_error is not None:
        reason = output_patterns.capture_reason(result, count_error)
        assert reason is not None
        return {}, _command_failure(
            check_run,
            reason,
            outcome="unsupported",
            diagnostics=diagnostics,
            combined=result.combined_text,
        )
    assert ran is not None and skipped is not None
    executed = ran - skipped
    if executed == 0:
        return {}, _command_failure(
            check_run,
            f"no test executed: {ran} ran, {skipped} skipped; "
            "zero tests is not a pass",
            rule=_NO_TEST_RULE,
            diagnostics=diagnostics,
            measurement={_TEST_COUNT: 0},
            combined=result.combined_text,
        )
    return {
        "measurement": {_TEST_COUNT: executed},
        "tests_ran": ran,
        "tests_skipped": skipped,
    }, None


def _leftover_findings(
    check_run: CheckRun, leftover_paths: Sequence[str], spec: CommandSpec,
) -> list[FindingDocument]:
    reference = f"{check_run.check.id}: {' '.join(spec.run)}"
    findings: list[FindingDocument] = []
    for entry, _count in Scratch.temporary_entries(leftover_paths):
        message = f"{reference}: {entry} left in the suite's TMPDIR"
        findings.append({
            ResultField.SUBJECT: entry,
            RULE_FIELD: f"{ADAPTER.name}/{_LEFTOVER_RULE}",
            "message": message,
            ResultField.BLOCKING: True,
        })
    return findings


def _command_evidence(
    result: RunResult,
    diagnostics: Diagnostics,
    deadline: float,
    *,
    spec: CommandSpec,
    check_run: CheckRun,
) -> CheckResult:
    combined = result.combined_text
    patterns = output_patterns.command_patterns(spec, spec.must_match)
    matches: output_patterns.PatternMatches = {}
    if patterns:
        matched, evaluation = output_patterns.pattern_matches(
            patterns,
            output_patterns.retained_output(result),
            max(0.0, deadline - time.monotonic()),
        )
        if matched is None:
            return _pattern_failure(
                diagnostics,
                evaluation,
                check_run=check_run,
            )
        matches = matched
    fields, failure = _command_test_fields(
        matches,
        diagnostics,
        result,
        spec=spec,
        check_run=check_run,
    )
    if failure is not None:
        return failure
    if spec.must_match_pattern is not None and not matches.get("must_match"):
        return _command_failure(
            check_run,
            f"output did not match must_match {spec.must_match!r}",
            rule=_OUTPUT_RULE,
            diagnostics=diagnostics,
            combined=combined,
            **fields,
        )
    return check_run.result(
        "pass",
        budget_seconds=spec.budget_seconds,
        diagnostics=diagnostics,
        **fields,
    )


def _report_command_result(
    result: CheckResult, leftover_paths: Sequence[str], spec: CommandSpec, check_run: CheckRun,
) -> CheckResult:
    if result.outcome != "pass":
        return result
    if leftover_paths:
        summary = Scratch.read_cleanup_errors(list(leftover_paths))
        assert summary is not None
        findings = _leftover_findings(check_run, leftover_paths, spec)
        result.outcome = CheckOutcome.FAIL
        result.reason = summary
        result.findings = findings
        for finding in findings:
            print(f"{check_run.prefix}: {finding[RULE_FIELD]}: {finding['message']}", file=sys.stderr)
        print(f"{check_run.prefix}: {summary}", file=sys.stderr)
        return result
    print(
        f"{check_run.prefix}: passed (exit 0, {result.duration_seconds:.2f}s)",
        flush=True,
    )
    return result


def _execute_command(
    expanded: list[str], context: AdapterContext, spec: CommandSpec, deadline: float,
) -> tuple[RunResult, list[str]]:
    temporary: Path | None = None
    environment: dict[str, str] | None = None
    if spec.tests_pattern_re is not None:
        temporary = Scratch.test_directory()
        environment = explicit_environment()
        environment["TMPDIR"] = str(temporary)
    result = None
    try:
        result = run(
            expanded,
            cwd=context.root,
            env=environment,
            limits=RunLimits(budget_seconds=max(0.0, deadline - time.monotonic())),
        )
    finally:
        if temporary is not None:
            passed = (
                result is not None
                and result.execution == ExecutionOutcome.COMPLETED
                and result.returncode == 0
            )
            leftover_paths = Scratch.finish_temporary(temporary, passed=passed)
        else:
            leftover_paths = []
    assert result is not None
    return result, leftover_paths


def _run_command(context: AdapterContext) -> CheckResult:
    """Expand the policy command, execute it and convert its output into check evidence."""
    spec, check_run, selected, _names = adapter_selection(context)
    assert isinstance(spec, CommandSpec)
    try:
        CheckDeadline.mark("command preparation")
        expanded, unsupported = _expand_run(spec, selected)
    except (OSError, UsageError) as error:
        return _command_failure(
            check_run,
            str(error),
            outcome=ExecutionOutcome.RUN_ERROR,
            execution=ExecutionOutcome.RUN_ERROR,
            diagnostics=Diagnostics(error=str(error)),
        )
    if unsupported is not None:
        return _command_failure(
            check_run,
            unsupported,
            outcome="unsupported",
            execution=ExecutionOutcome.RUN_ERROR,
            diagnostics=Diagnostics(error=unsupported),
        )
    deadline = check_run.start + spec.budget_seconds
    CheckDeadline.mark("command")
    result, leftover_paths = _execute_command(expanded, context, spec, deadline)
    diagnostics = result.diagnostics()
    failure = _termination_failure(result, diagnostics, check_run=check_run)
    if failure is not None:
        return failure
    outcome = _command_evidence(result, diagnostics, deadline, spec=spec, check_run=check_run)
    return _report_command_result(outcome, leftover_paths, spec, check_run)


ADAPTER = AdapterDescriptor(
    "command",
    ("run", "budget_seconds", "must_match", "tests_pattern", "skipped_pattern", "layer"),
    _parse_spec,
    _run_command,
    no_tests_hint=" (no tests_pattern)",
    budget=spec_budget,
    runs_suite=True,
    judges_tests=True,
    judges_non_code=True,
    measures="tree",
    profile_rule=ProfileRule(required=False, repository_wide=True),
    layer="configured",
    full_measurement_reason="command runtime dependencies have no measurement contract",
    can_skip_empty_selection=_uses_file_selection,
    guidance=AdapterGuidance(
        principle="Make the command verify a real guarantee and reliably signal success or failure.",
        fixes=(
            "Remove redundant work when another check already proves the same guarantee.",
            "Correct the underlying behavior or the command's arguments and required inputs.",
            "For test commands, count actual executed tests and exercise the original failure.",
        ),
        refused=(
            "Ignoring a nonzero exit or making the command always succeed.",
            "Counting skipped tests as executed or fabricating test totals.",
        ),
    ),
    rules=CatalogRule.catalog((), _EXIT_RULE, _OUTPUT_RULE, _NO_TEST_RULE, _LEFTOVER_RULE),
)
