"""Configure and run command checks, including tool and file expansion."""
from __future__ import annotations

import re
import time
from dataclasses import dataclass
from functools import partial
from pathlib import Path
from typing import Final, TypedDict, Unpack

from . import output_patterns, policy
from .guidance import AdapterGuidance
from .adapter_core import (
    AdapterContext, AdapterDescriptor, ProfileRule, spec_budget, adapter_selection, catalog_rules,
)
from .files import select_files
from .gate_result import (
    BLOCKING_FIELD,
    FAIL,
    NAME_FIELD,
    SUBJECT_FIELD,
    CheckResult,
    FindingDocument,
    TestEvidence,
    TimedCheck,
    check_result,
    tests_result,
)
from .languages import MutationSuite
from .policy import (
    DEFAULT_BUDGET_SECONDS,
    RULE_FIELD,
    CheckDef,
    IntegerBounds,
    ParsedSpec,
    RawTable,
    UnsupportedError,
    UsageError,
    config_error,
    integer,
    string,
)
from .runner import (
    COMPLETED,
    EXECUTION_ERROR,
    Diagnostics,
    RunLimits,
    RunResult,
    default_workers,
    execution_outcome,
    mark_step,
    run,
)
from .tools import tool_binary

_EXIT_RULE = "exit-status"
_OUTPUT_RULE = "output-mismatch"
_NO_TEST_RULE = "no-test-executed"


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
    spec = _parse_command(raw, path, full_key)
    evidence = ("tests",) if spec.tests_pattern is not None else ("static",)
    return ParsedSpec(spec, "command-exit/1", evidence)


def _parse_command(
    raw: RawTable, path: Path, full_key: str
) -> CommandSpec:
    run = policy.command_argv(raw, path, full_key)
    if not run:
        raise config_error(path, f"{full_key}.run", "a non-empty argument list", "an empty list")
    budget = integer(
        raw,
        "budget_seconds",
        path,
        f"{full_key}.budget_seconds",
        bounds=IntegerBounds(default=DEFAULT_BUDGET_SECONDS, minimum=1),
    )
    must_match: str | None = None
    pattern: re.Pattern[str] | None = None
    if "must_match" in raw:
        must_match = string(raw, "must_match", path, f"{full_key}.must_match")
        try:
            pattern = re.compile(must_match)
        except re.error as error:
            raise config_error(
                path,
                f"{full_key}.must_match",
                "a valid regular expression",
                str(error),
            ) from error
    tests_text, tests_re, skipped_text, skipped_re = output_patterns.test_patterns(
        raw, path, full_key
    )
    return CommandSpec(
        tuple(run),
        budget,
        must_match,
        pattern,
        tests_text,
        tests_re,
        skipped_text,
        skipped_re,
    )


def _file_argument(name: str) -> str:
    return f"./{name}" if name.startswith("-") else name


def _is_files_argument(argument: str) -> bool:
    """Identify the standalone token that expands into selected repository paths."""
    return argument == "{files}"


def _uses_file_selection(context: AdapterContext) -> bool:
    spec = context.check.spec
    assert isinstance(spec, CommandSpec)
    return any(map(_is_files_argument, spec.run))


_TOOL_ARGUMENT = re.compile(rf"\{{tool:(?P<{NAME_FIELD}>[^{{}}]+)\}}")
_OUTCOME_FIELD: Final = "outcome"
_TEST_COUNT = "tests"


def _expand_argument(
    argument: str, file_arguments: list[str], workers: str | None,
) -> tuple[list[str], str | None]:
    if _is_files_argument(argument):
        return file_arguments, None
    if argument == policy.WORKERS_TOKEN:
        assert workers is not None
        return [workers], None
    match = _TOOL_ARGUMENT.fullmatch(argument)
    if match is None:
        return [argument], None
    try:
        return [str(tool_binary(match.group(NAME_FIELD)))], None
    except UnsupportedError as error:
        return [], str(error)


def _expand_run(
    spec: CommandSpec, files: list[str]
) -> tuple[list[str], str | None]:
    file_arguments = [_file_argument(name) for name in files]
    workers = str(default_workers()) if policy.WORKERS_TOKEN in spec.run else None
    expanded: list[str] = []
    for argument in spec.run:
        parts, unsupported = _expand_argument(argument, file_arguments, workers)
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


def _command_failure(
    check: CheckDef,
    spec: CommandSpec,
    start: float,
    prefix: str,
    reason: str,
    **fields: Unpack[_FailureFields],
) -> CheckResult:
    evidence = TestEvidence(
        outcome=fields.get(_OUTCOME_FIELD, FAIL),
        execution=fields.get("execution", COMPLETED),
        diagnostics=fields.get("diagnostics"),
        measurement=fields.get("measurement"),
        combined=fields.get("combined"),
    )
    findings: list[FindingDocument] = []
    if "rule" in fields:
        rule = f"{ADAPTER.name}/{fields['rule']}"
        prefix = f"{prefix}: {rule}"
        findings.append({SUBJECT_FIELD: "check", RULE_FIELD: rule, "message": reason, BLOCKING_FIELD: True})
    return tests_result(
        reason, source=TimedCheck(check=check, spec=spec, start=start, prefix=prefix), evidence=evidence,
        tests_ran=fields.get("tests_ran"), tests_skipped=fields.get("tests_skipped"), findings=findings,
    )


def _expanded_or_failure(
    check: CheckDef,
    spec: CommandSpec,
    selected: list[str],
    prefix: str,
    start: float,
) -> tuple[list[str] | None, CheckResult | None]:
    try:
        mark_step("command preparation")
        expanded, unsupported = _expand_run(spec, selected)
    except (OSError, UsageError) as error:
        return None, _command_failure(
            check,
            spec,
            start,
            prefix,
            str(error),
            outcome=EXECUTION_ERROR,
            execution=EXECUTION_ERROR,
            diagnostics=Diagnostics(error=str(error)),
        )
    if unsupported is not None:
        return None, _command_failure(
            check,
            spec,
            start,
            prefix,
            unsupported,
            outcome="unsupported",
            execution=EXECUTION_ERROR,
            diagnostics=Diagnostics(error=unsupported),
        )
    return expanded, None


@dataclass(frozen=True, kw_only=True)
class _CommandStart:
    check: CheckDef
    spec: CommandSpec
    start: float
    prefix: str


def _termination_failure(
    result: RunResult,
    diagnostics: Diagnostics,
    *,
    status: _CommandStart,
) -> CheckResult | None:
    check = status.check
    spec = status.spec
    start = status.start
    prefix = status.prefix
    combined = result.combined_text
    outcome = execution_outcome(result.execution)
    if outcome.error:
        return _command_failure(
            check,
            spec,
            start,
            prefix,
            result.error or "cannot run command",
            outcome=EXECUTION_ERROR,
            execution=outcome.name,
            diagnostics=diagnostics,
        )
    if outcome.budget:
        return _command_failure(
            check,
            spec,
            start,
            prefix,
            f"command exceeded its {spec.budget_seconds} second budget",
            execution=outcome.name,
            diagnostics=diagnostics,
            combined=combined,
        )
    if outcome.signal:
        assert result.returncode is not None
        return _command_failure(
            check,
            spec,
            start,
            prefix,
            f"command terminated by signal {-result.returncode}",
            execution=outcome.name,
            diagnostics=diagnostics,
            combined=combined,
        )
    if result.returncode != 0:
        return _command_failure(
            check,
            spec,
            start,
            prefix,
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
    status: _CommandStart,
) -> CheckResult:
    if evaluation is not None and execution_outcome(evaluation.execution).budget:
        return _command_failure(
            status.check,
            status.spec,
            status.start,
            status.prefix,
            "output matching exceeded the remaining budget",
            execution=evaluation.execution,
            diagnostics=diagnostics,
        )
    return _command_failure(
        status.check,
        status.spec,
        status.start,
        status.prefix,
        "output matching failed",
        outcome=EXECUTION_ERROR,
        execution=EXECUTION_ERROR,
        diagnostics=diagnostics,
    )


def _command_test_fields(
    matches: output_patterns.PatternMatches,
    diagnostics: Diagnostics,
    result: RunResult,
    *,
    status: _CommandStart,
) -> tuple[_TestCounts, CheckResult | None]:
    spec = status.spec
    if spec.tests_pattern_re is None:
        return {}, None
    mark_step("test count analysis")
    ran, skipped, count_error = output_patterns.summarize_matches(
        spec, matches.get(_TEST_COUNT, []), matches.get("skipped", []),
    )
    if count_error is not None:
        reason = output_patterns.capture_reason(result, count_error)
        assert reason is not None
        return {}, _command_failure(
            status.check,
            spec,
            status.start,
            status.prefix,
            reason,
            outcome="unsupported",
            diagnostics=diagnostics,
            combined=result.combined_text,
        )
    assert ran is not None and skipped is not None
    executed = ran - skipped
    if executed == 0:
        return {}, _command_failure(
            status.check,
            spec,
            status.start,
            status.prefix,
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


def _command_evidence(
    result: RunResult,
    diagnostics: Diagnostics,
    deadline: float,
    *,
    status: _CommandStart,
) -> CheckResult:
    spec = status.spec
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
                status=status
            )
        matches = matched
    fields, failure = _command_test_fields(
        matches,
        diagnostics,
        result,
        status=status
    )
    if failure is not None:
        return failure
    if spec.must_match_pattern is not None and not matches.get("must_match"):
        return _command_failure(
            status.check,
            spec,
            status.start,
            status.prefix,
            f"output did not match must_match {spec.must_match!r}",
            rule=_OUTPUT_RULE,
            diagnostics=diagnostics,
            combined=combined,
            **fields,
        )
    outcome = check_result(
        status.check,
        status.start,
        "pass",
        budget_seconds=spec.budget_seconds,
        diagnostics=diagnostics,
        **fields,
    )
    print(
        f"{status.prefix}: passed (exit 0, {outcome.duration_seconds:.2f}s)",
        flush=True,
    )
    return outcome


def _run_command(context: AdapterContext) -> CheckResult:
    """Expand the policy command, execute it and convert its output into check evidence."""
    root, check, prefix = context.root, context.check, context.prefix
    spec, start, selected, _names = adapter_selection(context)
    assert isinstance(spec, CommandSpec)
    expanded, failure = _expanded_or_failure(
        check, spec, selected, prefix, start
    )
    if failure is not None:
        return failure
    assert expanded is not None
    deadline = start + spec.budget_seconds
    mark_step("command")
    result = run(
        expanded,
        cwd=root,
        limits=RunLimits(budget_seconds=max(0.0, deadline - time.monotonic())),
    )
    diagnostics = result.diagnostics()
    failure = _termination_failure(
        result, diagnostics, status=_CommandStart(check=check, spec=spec, start=start, prefix=prefix)
    )
    if failure is not None:
        return failure
    return _command_evidence(
        result,
        diagnostics,
        deadline,
        status=_CommandStart(check=check, spec=spec, start=start, prefix=prefix)
    )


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
    rules=catalog_rules((), _EXIT_RULE, _OUTPUT_RULE, _NO_TEST_RULE),
)
