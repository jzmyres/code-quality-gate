"""Configure and run command checks, including tool and file expansion."""
from __future__ import annotations

import re
import time
from .policy import IntegerBounds
from dataclasses import dataclass
from pathlib import Path
from typing import TypedDict, Unpack

from . import output_patterns, policy
from .files import format_class_names
from .gate_result import (
    TestEvidence, TimedCheck,
    AdapterContext, CheckResult, adapter_selection, check_result, tests_result,
)
from .policy import (
    DEFAULT_BUDGET_SECONDS,
    CheckDef,
    ParsedSpec,
    UnsupportedError,
    UsageError,
    config_error,
    integer,
    string,
)
from .runner import RunLimits, Diagnostics, RunResult, execution_outcome, mark_step, run
from .tools import tool_binary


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


def parse_spec(
    raw: dict[str, object], root: Path, path: Path, full_key: str
) -> ParsedSpec:
    """Validate the argument template and compile output patterns with their policy locations."""
    spec = _parse_command(raw, path, full_key)
    evidence = ("tests",) if spec.tests_pattern is not None else ("static",)
    return ParsedSpec(spec, "command-exit/1", evidence)


def _parse_command(
    raw: dict[str, object], path: Path, full_key: str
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


def is_files_argument(argument: str) -> bool:
    """Identify the standalone token that expands into selected repository paths."""
    return argument == "{files}"


_TOOL_ARGUMENT = re.compile(r"\{tool:(?P<name>[^{}]+)\}")


def _expand_run(
    spec: CommandSpec, files: list[str]
) -> tuple[list[str], str | None]:
    file_arguments = [_file_argument(name) for name in files]
    expanded: list[str] = []
    for argument in spec.run:
        if is_files_argument(argument):
            expanded.extend(file_arguments)
            continue
        match = _TOOL_ARGUMENT.fullmatch(argument)
        if match is not None:
            try:
                expanded.append(str(tool_binary(match.group("name"))))
            except UnsupportedError as error:
                return [], str(error)
            continue
        expanded.append(argument)
    return expanded, None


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


def _command_failure(
    check: CheckDef,
    spec: CommandSpec,
    start: float,
    prefix: str,
    reason: str,
    **fields: Unpack[_FailureFields],
) -> CheckResult:
    evidence = TestEvidence(
        outcome=fields.get("outcome", "fail"),
        execution=fields.get("execution", "completed"),
        diagnostics=fields.get("diagnostics"),
        measurement=fields.get("measurement"),
        combined=fields.get("combined"),
    )
    return tests_result(
        reason, source=TimedCheck(check=check, spec=spec, start=start, prefix=prefix), evidence=evidence,
        tests_ran=fields.get("tests_ran"), tests_skipped=fields.get("tests_skipped"),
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
    except UsageError as error:
        return None, _command_failure(
            check,
            spec,
            start,
            prefix,
            str(error),
            outcome="error",
            execution="error",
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
            execution="error",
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
            outcome="error",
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
    if evaluation is not None and evaluation.execution == "budget":
        return _command_failure(
            status.check,
            status.spec,
            status.start,
            status.prefix,
            "output matching exceeded the remaining budget",
            execution="budget",
            diagnostics=diagnostics,
        )
    return _command_failure(
        status.check,
        status.spec,
        status.start,
        status.prefix,
        "output matching failed",
        outcome="error",
        execution="error",
        diagnostics=diagnostics,
    )


def _command_test_fields(
    matches: output_patterns.PatternMatches,
    diagnostics: Diagnostics,
    combined: str,
    *,
    status: _CommandStart,
) -> tuple[_TestCounts, CheckResult | None]:
    spec = status.spec
    if spec.tests_pattern_re is None:
        return {}, None
    mark_step("test count analysis")
    ran, skipped, count_error = output_patterns.summarize_matches(
        spec, matches.get("tests", []), matches.get("skipped", []),
    )
    if count_error is not None:
        return {}, _command_failure(
            status.check,
            spec,
            status.start,
            status.prefix,
            count_error,
            outcome="unsupported",
            diagnostics=diagnostics,
            combined=combined,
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
            diagnostics=diagnostics,
            measurement={"tests": 0},
            combined=combined,
        )
    return {
        "measurement": {"tests": executed},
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
            combined,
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
        combined,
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


def run_command(context: AdapterContext) -> CheckResult:
    """Expand the policy command, execute it and convert its output into check evidence."""
    root, check, prefix = context.root, context.check, context.prefix
    spec, start, selected, names = adapter_selection(context)
    assert isinstance(spec, CommandSpec)
    if any(map(is_files_argument, spec.run)) and not selected:
        return _command_failure(
            check,
            spec,
            start,
            prefix,
            f"no files selected (classes: {format_class_names(names)}); "
            "zero inputs is not a pass",
        )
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
