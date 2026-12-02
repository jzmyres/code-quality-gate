"""The verification-loss adapter: test counts, coverage pragmas and noqa."""
from __future__ import annotations

import io
import re
import sys
import time
import tokenize
from dataclasses import dataclass
from pathlib import Path

from . import policy
from .adapter_core import AdapterContext, AdapterDescriptor
from .files import select_files, source_languages
from .gate_result import (
    EXECUTED_FIELD,
    CheckResult,
    RatchetEvidence,
    evaluate_ratchet,
    load_check_baseline,
    ratchet_error,
    ratchet_result,
)
from .policy import (
    BaselineEntry,
    CheckDef,
    Config,
    GateError,
    ParsedSpec,
    RawTable,
    baseline_path,
    string,
    test_check_dependencies,
)
from .ratchet import Domain, Finding, Location
from .runner import Diagnostics, mark_step


@dataclass(frozen=True)
class _VerificationSpec:
    requires: str | None


def _parse_spec(
    raw: RawTable, root: Path, path: Path, full_key: str
) -> ParsedSpec:
    """Validate the verification baseline and required suite evidence from policy."""
    requires: str | None = None
    if "requires" in raw:
        requires = string(raw, "requires", path, f"{full_key}.requires")
    baseline = baseline_path(raw, root, path, full_key)
    return ParsedSpec(
        _VerificationSpec(requires),
        "verification/1",
        (),
        threshold=0,
        baseline=baseline,
        requires=requires,
    )


def _verification_entry_direction(subject: str, configured: str) -> str:
    """Use a minimum bound for executed test counts and ceilings for exclusions or skips."""
    if subject.startswith("tests:") and subject.endswith(":executed"):
        return "min"
    return "max"


NOQA = re.compile(r"#\s*noqa\b", re.IGNORECASE)
FILE_NOQA = re.compile(
    r"#\s*(?:ruff|flake8)\s*:\s*(?i:noqa)"
    r"(?:\s*:\s*[A-Z]+[0-9]+(?:[\s,]+[A-Z]+[0-9]+)*"
    r"|(?=$|#|\s+(?:$|[^\s:])))"
)
FLAKE8_FILE_NOQA = re.compile(r"# flake8[:=]\s*noqa", re.IGNORECASE)
FILE_IGNORE = re.compile(
    r"#\s*ruff\s*:\s*file-ignore\s*\[\s*"
    r"[A-Za-z][A-Za-z0-9-]*(?:\s*,\s*[A-Za-z][A-Za-z0-9-]*)*\s*,?\s*\]"
)
ISORT_FILE_SKIP = re.compile(r"isort: ?skip_file")


def _location(relative: str, lines: list[int]) -> str:
    if not lines:
        return relative
    return f"{relative}:{lines[0]}"


def _noqa_token_line(token: tokenize.TokenInfo) -> int | None:
    if token.type != tokenize.COMMENT:
        return None
    if NOQA.search(token.string) is None:
        return None
    return token.start[0]


def _file_noqa_matches(comment: str) -> list[re.Match[str]]:
    ruff = FILE_NOQA.search(comment)
    flake8 = FLAKE8_FILE_NOQA.match(comment)
    matches = [ruff] if ruff is not None else []
    if flake8 is not None and (ruff is None or flake8.start() != ruff.start()):
        matches.insert(0, flake8)
    return matches


def _file_suppression_matches(token: tokenize.TokenInfo) -> list[re.Match[str]]:
    matches = list(ISORT_FILE_SKIP.finditer(token.string))
    if token.line[:token.start[1]].strip():
        return matches
    matches.extend(_file_noqa_matches(token.string))
    if token.start[1] == 0:
        file_ignore = FILE_IGNORE.match(token.string)
        if file_ignore is not None:
            matches.append(file_ignore)
    return sorted(matches, key=lambda match: match.start())


def _file_suppressions(token: tokenize.TokenInfo) -> list[tuple[int, str]]:
    if token.type != tokenize.COMMENT:
        return []
    return [(token.start[0], match.group()) for match in _file_suppression_matches(token)]


def _noqa_lines(
    relative: str, source: str
) -> tuple[list[int], list[tuple[int, str]]]:
    lines: list[int] = []
    file_suppressions: list[tuple[int, str]] = []
    try:
        tokens = tokenize.generate_tokens(io.StringIO(source).readline)
        for token in tokens:
            line = _noqa_token_line(token)
            if line is not None:
                lines.append(line)
            file_suppressions.extend(_file_suppressions(token))
    except (tokenize.TokenError, SyntaxError) as error:
        raise GateError(f"cannot tokenize {relative}: {error}") from error
    return lines, file_suppressions


def _file_suppression_location(relative: str, directives: list[tuple[int, str]]) -> str:
    if not directives:
        return relative
    line, directive = directives[0]
    return f"{relative}:{line} ({directive})"


def _measure_exclusions(
    relative: str, source: str
) -> list[Finding]:
    noqa, file_suppressions = _noqa_lines(relative, source)
    return [
        Finding(
            f"exclusions:{relative}:noqa",
            len(noqa),
            _location(relative, noqa),
            locations=tuple(Location(relative, line, line) for line in noqa),
            kind="exclusion",
        ),
        Finding(
            f"exclusions:{relative}:file-suppression",
            len(file_suppressions),
            _file_suppression_location(relative, file_suppressions),
            locations=tuple(
                Location(relative, line, line) for line, _ in file_suppressions
            ),
            kind="exclusion",
        ),
    ]


def _test_findings(
    check_id: str, ran: int, skipped: int
) -> list[Finding]:
    location = f"test summary {check_id}"
    return [
        Finding(
            f"tests:{check_id}:executed",
            ran - skipped,
            location,
            kind=EXECUTED_FIELD,
        ),
        Finding(
            f"tests:{check_id}:skipped",
            skipped,
            location,
            kind="skipped",
        ),
    ]


class _CrapExclusions:
    """The union of coverage exclusions from the measured subjects of each Python CRAP check."""

    def __init__(self) -> None:
        self.files: dict[str, set[int]] = {}

    @classmethod
    def measure(
        cls, config: Config, prior: dict[str, CheckResult]
    ) -> "_CrapExclusions":
        exclusions = cls()
        for check in config.checks.values():
            if check.adapter != "python_crap":
                continue
            result = prior.get(check.id)
            if result is None:
                raise GateError(
                    f"no-cover exclusions unreliable: {check.id} did not run"
                )
            exclusions._add(check.id, result)
        return exclusions

    def _add(self, identifier: str, result: CheckResult) -> None:
        if result.excluded_lines is None:
            raise GateError(
                f"no-cover exclusions unreliable: {identifier} reported no "
                "measurement"
            )
        for relative, lines in result.excluded_lines.items():
            self.files.setdefault(relative, set()).update(lines)

    def findings(self) -> list[Finding]:
        findings: list[Finding] = []
        for relative, excluded in self.files.items():
            lines = sorted(excluded)
            findings.append(
                Finding(
                    f"exclusions:{relative}:no-cover",
                    len(lines),
                    _location(relative, lines),
                    locations=tuple(
                        Location(relative, line, line) for line in lines
                    ),
                    kind="exclusion",
                )
            )
        return findings


def _measure_verification(
    root: Path,
    files: list[str],
    test_counts: list[tuple[str, int, int]],
    no_cover: _CrapExclusions,
) -> list[Finding]:
    findings: list[Finding] = no_cover.findings()
    for check_id, ran, skipped in test_counts:
        findings.extend(_test_findings(check_id, ran, skipped))
    for relative in files:
        try:
            source = (root / relative).read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError) as error:
            raise GateError(f"cannot read {relative}: {error}") from error
        findings.extend(_measure_exclusions(relative, source))
    findings.sort(key=lambda item: item.subject)
    return findings


def _recorded_test_counts(
    result: CheckResult,
) -> tuple[int, int] | None:
    if result.tests_ran is None or result.tests_skipped is None:
        return None
    return result.tests_ran, result.tests_skipped


def _missing_test_count(
    identifier: str, result: CheckResult
) -> str | None:
    if _recorded_test_counts(result) is None:
        return (
            f"test counts unreliable: {identifier} recorded no "
            "ran/skipped counts"
        )
    return None


def _count_problem(
    identifier: str, result: CheckResult | None
) -> str | None:
    if result is None:
        return f"test counts unreliable: {identifier} did not run"
    if result.outcome != "pass":
        return f"test counts unreliable: {identifier} did not pass"
    return _missing_test_count(identifier, result)


def _verification_counts(
    check: CheckDef, prior: dict[str, CheckResult]
) -> tuple[list[tuple[str, int, int]] | None, str | None]:
    spec = check.spec
    assert isinstance(spec, _VerificationSpec)
    identifiers = test_check_dependencies(spec.requires, prior.values())
    if not identifiers:
        return None, "no test adapter check to measure"
    counts: list[tuple[str, int, int]] = []
    for identifier in identifiers:
        result = prior.get(identifier)
        problem = _count_problem(identifier, result)
        if problem is not None:
            return None, problem
        assert result is not None
        recorded = _recorded_test_counts(result)
        assert recorded is not None
        counts.append((identifier, *recorded))
    return counts, None


def _verification_domain(findings: list[Finding]) -> Domain:
    return Domain.of_subjects(
        [finding.subject for finding in findings],
        "the measured Python files and test checks",
    )


@dataclass(frozen=True, kw_only=True)
class _VerificationContext:
    check: CheckDef
    start: float
    prefix: str


@dataclass(frozen=True, kw_only=True)
class _VerificationFiles:
    files: list[str]
    classes: dict[str, str]


def _verification_findings(
    root: Path,
    files: list[str],
    no_cover: _CrapExclusions,
    prior: dict[str, CheckResult],
    *,
    status: _VerificationContext,
) -> list[Finding] | CheckResult:
    check = status.check
    mark_step("verification test counts")
    counts, problem = _verification_counts(check, prior)
    if problem is not None:
        print(f"{status.prefix}: {problem}", file=sys.stderr)
        return ratchet_result(
            check,
            status.start,
            "unsupported",
            evidence=RatchetEvidence(diagnostics=Diagnostics(error=problem), reason=problem),
        )
    assert counts is not None
    mark_step("verification analysis")
    try:
        return _measure_verification(root, files, counts, no_cover)
    except GateError as error:
        return ratchet_error(check, status.start, status.prefix, error)


def _verification_measurement(
    root: Path,
    config: Config,
    prior: dict[str, CheckResult],
    *,
    status: _VerificationContext,
    selection: _VerificationFiles,
) -> list[Finding] | CheckResult:
    mark_step("file selection")
    selected, _names = select_files(config, status.check, selection.files, selection.classes)
    mark_step("Python file selection")
    try:
        languages = source_languages(root, selected, config, selection.classes)
        python_files = [path for path, language in languages.items() if language == "python"]
        no_cover = _CrapExclusions.measure(config, prior)
    except GateError as error:
        return ratchet_error(status.check, status.start, status.prefix, error)
    return _verification_findings(
        root,
        python_files,
        no_cover,
        prior,
        status=status
    )


def _verification_entries(
    check: CheckDef, start: float, prefix: str
) -> tuple[list[BaselineEntry], None] | tuple[None, CheckResult]:
    try:
        mark_step("baseline loading")
        return (load_check_baseline(check), None)
    except GateError as error:
        return None, ratchet_error(check, start, prefix, error)


def _verification_ratchet(
    check: CheckDef,
    findings: list[Finding],
    prefix: str,
    start: float,
) -> CheckResult:
    entries, failure = _verification_entries(check, start, prefix)
    if failure is not None:
        return failure
    assert entries is not None
    mark_step("verification domain analysis")
    domain = _verification_domain(findings)
    ratchet, reason = evaluate_ratchet(
        findings, entries, check, prefix, domain
    )
    if ratchet is None:
        return ratchet_result(
            check, start, reason or "error", evidence=RatchetEvidence(reason=reason)
        )
    result = ratchet_result(
        check, start, ratchet.outcome, evidence=RatchetEvidence(ratchet=ratchet)
    )
    if ratchet.satisfied:
        print(
            f"{prefix}: {len(findings)} subjects within baseline",
            flush=True,
        )
    return result


def _run_verification(context: AdapterContext) -> CheckResult:
    """Compare test totals and measured source exemptions with their accepted bounds."""
    root, config, check = context.root, context.config, context.check
    selected_files, file_classes = context.files, context.classes
    prefix, prior = context.prefix, context.prior
    start = time.monotonic()
    measured = _verification_measurement(
        root,
        config,
        prior,
        status=_VerificationContext(check=check, start=start, prefix=prefix),
        selection=_VerificationFiles(files=selected_files, classes=file_classes),
    )
    if isinstance(measured, CheckResult):
        return measured
    return _verification_ratchet(check, measured, prefix, start)


ADAPTER = AdapterDescriptor(
    policy.AdapterName.VERIFICATION,
    ("requires", "baseline"),
    _parse_spec,
    _run_verification,
    location_coverage="partial",
    default_direction="max",
    requires_tests=True,
    entry_direction=_verification_entry_direction,
    runs_suite=False,
    measures="tree",
    layer=policy.DETAIL_LAYER,
    advisory_context_adapters=(policy.AdapterName.COMMAND, policy.AdapterName.PYTHON_TESTS,
                               policy.AdapterName.ELISP_TESTS, policy.AdapterName.PYTHON_CRAP),
)
