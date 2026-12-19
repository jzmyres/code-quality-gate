"""Shared output pattern validation, bounded matching and summary counts."""
from __future__ import annotations

import json
import re
import sys
import time
from pathlib import Path
from typing import Protocol

from .json_input import array, load_json, mapping, optional_field
from .policy import RawTable, Reader
from .runner import BUDGET_EXCEEDED, COMPLETED, RunLimits, RunResult, mark_step, run, temporary_directory


REGEX_RUNNER = Path(__file__).with_name("regexrun.py")


class SummaryPatterns(Protocol):
    """Configured test summary patterns."""

    @property
    def tests_pattern(self) -> str | None:
        """Pattern capturing the ran count."""
        ...

    @property
    def skipped_pattern(self) -> str | None:
        """Pattern capturing the skipped count."""
        ...

    @property
    def skipped_pattern_re(self) -> re.Pattern[str] | None:
        """Compiled skipped pattern, when configured."""
        ...


type PatternMatches = dict[str, list[list[str | None]]]


def _one_group_pattern(
    raw: RawTable, key: str, path: Path, full_key: str
) -> tuple[str | None, re.Pattern[str] | None]:
    if key not in raw:
        return None, None
    text = Reader.string(raw, key, path, full_key)
    try:
        pattern = re.compile(text, re.MULTILINE)
    except re.error as error:
        raise Reader.config_error(
            path,
            full_key,
            "a valid regular expression",
            str(error),
        ) from error
    if pattern.groups != 1:
        raise Reader.config_error(
            path,
            full_key,
            "a regular expression with one capture group",
            f"{pattern.groups} capture groups",
        )
    return text, pattern


def test_patterns(
    raw: RawTable, path: Path, full_key: str
) -> tuple[
    str | None,
    re.Pattern[str] | None,
    str | None,
    re.Pattern[str] | None,
]:
    """Validate and compile the executed and skipped count patterns from policy."""
    if "skipped_pattern" in raw and "tests_pattern" not in raw:
        raise Reader.config_error(
            path,
            f"{full_key}.skipped_pattern",
            "tests_pattern in the same check",
            "skipped_pattern without tests_pattern",
        )
    tests_text, tests_re = _one_group_pattern(
        raw, "tests_pattern", path, f"{full_key}.tests_pattern"
    )
    skipped_text, skipped_re = _one_group_pattern(
        raw, "skipped_pattern", path, f"{full_key}.skipped_pattern"
    )
    return tests_text, tests_re, skipped_text, skipped_re


def command_patterns(spec: SummaryPatterns, must_match: str | None = None) -> dict[str, str]:
    """Collect the compiled output predicates used to judge a command result."""
    patterns: dict[str, str] = {}
    for name, value in (("tests", spec.tests_pattern), ("skipped", spec.skipped_pattern)):
        if value is not None:
            patterns[name] = value
    if must_match is not None:
        patterns["must_match"] = must_match
    return patterns


def retained_output(result: RunResult) -> str:
    """Use the retained tail after the captured head without matching overlap twice."""
    if not result.output_truncated:
        return result.combined_text
    captured = len(result.stdout) + len(result.stderr)
    overlap = max(0, captured + len(result.output_tail) - result.output_bytes)
    tail = result.output_tail[overlap:]
    if overlap == 0 or result.output_tail[overlap - 1] != ord("\n"):
        tail = tail.partition(b"\n")[2]
    return result.combined_text + "\n" + tail.decode("utf-8", "replace")


def capture_reason(result: RunResult, error: str | None) -> str | None:
    """Name the capture loss when retained output cannot establish the count."""
    if error is not None and result.output_truncated:
        return f"output of {result.output_bytes} bytes exceeded the capture; {error}"
    return error


def match_summary(
    spec: SummaryPatterns, result: RunResult, remaining: float, *, must_match: str | None = None,
) -> tuple[int | None, int | None, str | None]:
    """Verify the configured test summary and return counts or a refusal reason."""
    matches, evaluation = pattern_matches(
        command_patterns(spec, must_match), retained_output(result), remaining,
    )
    if matches is None:
        detail = "no matching result" if evaluation is None else evaluation.error or evaluation.execution
        return None, None, f"could not match the configured test summary: {detail}"
    if must_match is not None and not matches.get("must_match"):
        return None, None, f"must_match {must_match!r} did not match the command output"
    ran, skipped, reason = summarize_matches(spec, matches.get("tests", []), matches.get("skipped", []))
    return ran, skipped, capture_reason(result, reason)


def completed_tests_reason(ran: int, skipped: int) -> str | None:
    """Require at least one unskipped case in a cohort."""
    if ran - skipped > 0:
        return None
    if ran == 0:
        return "0 tests ran"
    return f"{skipped} of {ran} tests skipped"


def pattern_matches(
    patterns: dict[str, str], text: str, budget_seconds: float
) -> tuple[PatternMatches | None, RunResult | None]:
    """Match configured expressions within the time budget and return their captured values."""
    deadline = time.monotonic() + max(0.0, budget_seconds)
    with temporary_directory(prefix="qg-regex-") as temporary:
        job = Path(temporary) / "job.json"
        mark_step("output matching preparation")
        _write_pattern_job(job, patterns, text)
        mark_step("output matching")
        argv = (sys.executable, "-I", str(REGEX_RUNNER), str(job))
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return None, RunResult(argv, BUDGET_EXCEEDED, None, timed_out=True)
        result = run(
            list(argv), limits=RunLimits(budget_seconds=remaining),
        )
    if result.execution != COMPLETED or result.returncode != 0:
        return None, result
    try:
        mark_step("output matching analysis")
        return _read_pattern_matches(result.stdout_text), result
    except ValueError:
        return None, result


def _read_pattern_matches(text: str) -> PatternMatches:
    document = mapping(load_json(text), "pattern matches")
    return {
        name: [
            [optional_field(group, str, name) for group in array(groups, name)]
            for groups in array(matches, name)
        ]
        for name, matches in document.items()
    }


def _write_pattern_job(job: Path, patterns: dict[str, str], text: str) -> None:
    job.write_text(json.dumps({"text": text, "patterns": patterns}), encoding="utf-8")


def _capture_count(
    text: str | None, pattern: str, label: str
) -> tuple[int | None, str | None]:
    if text is None:
        return 0, None
    if re.fullmatch(r"[0-9]+", text) is None:
        return (
            None,
            f"{label}_pattern {pattern!r} captured "
            f"{text!r}, which is not a test count "
            "(expected a non-negative integer)",
        )
    return int(text), None


def _skipped_from_matches(
    spec: SummaryPatterns, matches: list[list[str | None]]
) -> tuple[int | None, str | None]:
    if spec.skipped_pattern_re is None or not matches:
        return 0, None
    if len(matches) > 1:
        return (
            None,
            f"ambiguous skipped summary: skipped_pattern "
            f"{spec.skipped_pattern!r} matched {len(matches)} times",
        )
    assert spec.skipped_pattern is not None
    return _capture_count(
        matches[0][0], spec.skipped_pattern, "skipped"
    )


def summarize_matches(
    spec: SummaryPatterns,
    tests_matches: list[list[str | None]],
    skipped_matches: list[list[str | None]],
) -> tuple[int | None, int | None, str | None]:
    """Convert captured suite counts into the executed and skipped test totals."""
    if not tests_matches:
        return (
            None,
            None,
            f"tests_pattern {spec.tests_pattern!r} did not match the "
            "command output",
        )
    if len(tests_matches) > 1:
        return (
            None,
            None,
            f"ambiguous test summary: tests_pattern {spec.tests_pattern!r} "
            f"matched {len(tests_matches)} times",
        )
    assert spec.tests_pattern is not None
    ran, error = _capture_count(
        tests_matches[0][0], spec.tests_pattern, "tests"
    )
    if error is not None:
        return None, None, error
    assert ran is not None
    skipped, error = _skipped_from_matches(spec, skipped_matches)
    if error is not None:
        return None, None, error
    assert skipped is not None
    if skipped > ran:
        return (
            None,
            None,
            f"skipped {skipped} tests but only {ran} ran",
        )
    return ran, skipped, None
