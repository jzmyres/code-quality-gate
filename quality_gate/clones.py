"""jscpd invocation, SARIF parsing and clone measurement."""
from __future__ import annotations

import json
import sys
import urllib.parse
from collections import Counter
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import NamedTuple

from . import policy
from .adapter_core import OCCURRENCE_FAILURE_WORDING, AdapterContext, AdapterDescriptor, adapter_selection
from .digest_fields import RecordValue, is_record_value
from .files import SOURCE_LANGUAGE_BY_SUFFIX, format_class_names, read_regular, source_languages
from .gate_result import (
    ERROR,
    NAME_FIELD,
    PATH_FIELD,
    CheckResult,
    RatchetEvidence,
    budget_detail,
    evaluate_ratchet,
    load_check_baseline,
    ratchet_result,
)
from .json_input import load_json
from .policy import (
    BASELINE_FILES,
    DEFAULT_MAX_BYTES,
    RATCHET_BUDGET_SECONDS,
    BaselineEntry,
    CheckDef,
    GateError,
    IntegerBounds,
    ParsedSpec,
    RawTable,
    UnsupportedError,
    baseline_path,
    integer,
)
from .ratchet import Domain, Finding, Location, RatchetResult
from .runner import (
    COMPLETED,
    Diagnostics,
    RunLimits,
    RunResult,
    execution_outcome,
    mark_step,
    run,
    temporary_directory,
)
from .tools import tool_binary

DEFAULT_MIN_TOKENS = 50
MIN_LINES = 5
_MIN_TOKENS_FIELD = "min_tokens"
_JSCPD = "jscpd"
_SUMMARY_FIELD = "summary"
_TOKENS_FIELD = "tokens"
_FORMAT_FIELD = "format"
_JSCPD_FORMAT_BY_LANGUAGE = {
    language: language for language in SOURCE_LANGUAGE_BY_SUFFIX.values()
}
_IGNORE_PREFIX = "jscpd:" + "ignore"
_IGNORE_DIRECTIVES = (_IGNORE_PREFIX + "-start", _IGNORE_PREFIX + "-end")


@dataclass(frozen=True)
class _CloneSpec:
    min_tokens: int


def _parse_spec(
    raw: RawTable, root: Path, path: Path, full_key: str
) -> ParsedSpec:
    """Validate the clone threshold and optional baseline before invoking the detector."""
    min_tokens = integer(
        raw,
        _MIN_TOKENS_FIELD,
        path,
        f"{full_key}.min_tokens",
        bounds=IntegerBounds(default=DEFAULT_MIN_TOKENS, minimum=1),
    )
    baseline = baseline_path(raw, root, path, full_key)
    return ParsedSpec(
        _CloneSpec(min_tokens),
        "jscpd-clone-occurrences/1",
        ("duplication",),
        threshold=0,
        baseline=baseline,
    )


def _no_completed(report: Path, detail: str) -> UnsupportedError:
    return UnsupportedError(
        f"no completed jscpd run: {report}: {detail}"
    )


def _read_report(report: Path) -> RecordValue:
    try:
        document = load_json(report.read_text(encoding="utf-8"))
        if is_record_value(document):
            return document
        raise ValueError("invalid document value")
    except OSError as error:
        raise _no_completed(report, f"cannot read report: {error}") from error
    except (ValueError, UnicodeDecodeError) as error:
        raise _no_completed(report, f"invalid JSON: {error}") from error


def _required_object[Value](
    value: Value, report: Path, message: str
) -> RawTable:
    if not isinstance(value, dict):
        raise _no_completed(report, message)
    return value


class _CloneEvidenceError(UnsupportedError):
    """A jscpd run did not produce complete clone evidence."""

    def __init__(
        self,
        message: str,
        *,
        diagnostics: Diagnostics | None = None,
        execution: str = COMPLETED,
    ) -> None:
        super().__init__(message)
        self.diagnostics = diagnostics
        self.execution = execution


@dataclass
class _CloneMeasurement:
    findings: list[Finding]
    diagnostics: Diagnostics
    execution: str
    error: str | None = None
    unsupported: bool = field(default=False, kw_only=True)


@dataclass(frozen=True)
class _Clone:
    fingerprint: str
    locations: tuple[Location, ...]
    complete: bool


def _sarif_path(uri: str, root: Path) -> str:
    parsed = urllib.parse.urlparse(uri)
    if parsed.scheme == "file":
        file_path = Path(urllib.parse.unquote(parsed.path))
        try:
            file_path = file_path.relative_to(root)
        except ValueError:
            pass
        return str(file_path)
    path = urllib.parse.unquote(uri)
    while path.startswith("./"):
        path = path[2:]
    absolute = Path(path)
    if absolute.is_absolute():
        try:
            return str(absolute.relative_to(root))
        except ValueError:
            return path
    return path


def _sarif_fields[Value](
    location: Mapping[str, Value], where: str, report: Path
) -> tuple[str, RawTable]:
    try:
        physical = location["physicalLocation"]
        if not isinstance(physical, dict):
            raise TypeError("physicalLocation is not an object")
        artifact = physical["artifactLocation"]
        if not isinstance(artifact, dict):
            raise TypeError("artifactLocation is not an object")
        uri = artifact["uri"]
        region: RawTable = physical.get("region", {})
    except (KeyError, TypeError) as error:
        raise _no_completed(
            report, f"{where}: missing location data"
        ) from error
    if not isinstance(uri, str):
        raise _no_completed(report, f"{where}: location uri is not a string")
    if not isinstance(region, dict):
        raise _no_completed(report, f"{where}: region is not an object")
    return uri, region


def _sarif_integer[Value](value: Value, name: str, where: str, report: Path) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise _no_completed(report, f"{where}: {name} is not an integer")
    return value


def _sarif_lines(region: RawTable, where: str, report: Path) -> tuple[int, int]:
    start = _sarif_integer(region.get("startLine"), "startLine", where, report)
    end = region.get("endLine", start)
    if end is None:
        end = start
    return start, _sarif_integer(end, "endLine", where, report)


class _SarifRange(NamedTuple):
    location: Location
    has_end_line: bool


def _sarif_range[Value](
    location: Mapping[str, Value], root: Path, where: str, report: Path
) -> _SarifRange:
    uri, region = _sarif_fields(location, where, report)
    start, end = _sarif_lines(region, where, report)
    return _SarifRange(Location(_sarif_path(uri, root), start, end), region.get("endLine") is not None)


def _sarif_location(
    location: RawTable, root: Path, where: str, report: Path
) -> str:
    span, _ = _sarif_range(location, root, where, report)
    return str(span)


def _complete_range(location: Location, *, has_end_line: bool) -> bool:
    path = Path(location.path)
    return (
        has_end_line
        and location.start_line > 0
        and location.end_line >= location.start_line
        and bool(location.path)
        and not path.is_absolute()
        and ".." not in path.parts
    )


def _sarif_run(report_document: RecordValue, report: Path) -> dict[str, RecordValue]:
    if not isinstance(report_document, dict):
        raise _no_completed(report, "expected a JSON object")
    runs = report_document.get("runs")
    if not isinstance(runs, list) or len(runs) != 1:
        raise _no_completed(report, "expected exactly one run")
    run = runs[0]
    if not isinstance(run, dict):
        raise _no_completed(report, "runs[0] is not an object")
    return run


def _sarif_results(run: dict[str, RecordValue], report: Path) -> list[RecordValue]:
    tool = run.get("tool")
    driver = tool.get("driver") if isinstance(tool, dict) else None
    if (
        not isinstance(driver, dict)
        or driver.get(NAME_FIELD) != _JSCPD
    ):
        raise _no_completed(report, "run was not produced by jscpd")
    results = run.get("results")
    if not isinstance(results, list):
        raise _no_completed(report, "runs[0].results is not a list")
    return results


def _sarif_fingerprint(result: dict[str, RecordValue], where: str, report: Path) -> str:
    fingerprints = result.get("partialFingerprints")
    fingerprint = (
        fingerprints.get("jscpdCloneHash/v1")
        if isinstance(fingerprints, dict)
        else None
    )
    if not isinstance(fingerprint, str) or not fingerprint:
        raise _no_completed(
            report,
            f"{where} has no "
            'partialFingerprints["jscpdCloneHash/v1"]',
        )
    return fingerprint


def _sarif_location_list(result: dict[str, RecordValue], where: str, report: Path) -> list[RecordValue]:
    locations = result.get("locations")
    related = result.get("relatedLocations", [])
    if not isinstance(locations, list) or not isinstance(related, list):
        raise _no_completed(report, f"{where} has malformed locations")
    return [*locations, *related]


def _sarif_raw_location(
    location: RecordValue, root: Path, where: str, report: Path,
) -> _SarifRange:
    if not isinstance(location, dict):
        raise _no_completed(report, f"{where} has a non-object location")
    return _sarif_range(location, root, where, report)


def _sarif_locations(
    locations: list[RecordValue], root: Path, where: str, report: Path,
    aliases: dict[str, str],
) -> tuple[tuple[Location, ...], bool]:
    formatted: list[Location] = []
    seen: set[Location] = set()
    complete = True
    for location in locations:
        span, has_end_line = _sarif_raw_location(location, root, where, report)
        span = replace(span, path=aliases.get(span.path, span.path))
        complete &= _complete_range(span, has_end_line=has_end_line)
        if span not in seen:
            seen.add(span)
            formatted.append(span)
    if not formatted:
        raise _no_completed(report, f"{where} has no locations")
    return tuple(formatted), complete and len(formatted) >= 2


def _sarif_clone(
    result: RecordValue, index: int, root: Path, report: Path, aliases: dict[str, str],
) -> _Clone:
    where = f"runs[0].results[{index}]"
    if not isinstance(result, dict):
        raise _no_completed(report, f"{where} is not an object")
    fingerprint = _sarif_fingerprint(result, where, report)
    raw_locations = _sarif_location_list(result, where, report)
    locations, complete = _sarif_locations(raw_locations, root, where, report, aliases)
    return _Clone(fingerprint, locations, complete)


def _parse_sarif(report: Path, root: Path, aliases: dict[str, str] | None = None) -> list[_Clone]:
    run = _sarif_run(_read_report(report), report)
    results = _sarif_results(run, report)
    source_paths = aliases or {}
    return [_sarif_clone(result, index, root, report, source_paths) for index, result in enumerate(results)]


def _format_source(raw: RecordValue) -> int | None:
    if not isinstance(raw, dict):
        return None
    sources = raw.get("sources")
    if isinstance(sources, bool) or not isinstance(sources, int):
        return None
    return sources


def _format_sources[Value](formats: Value) -> dict[str, int] | None:
    if not isinstance(formats, dict):
        return None
    analyzed: dict[str, int] = {}
    for name, raw in formats.items():
        sources = _format_source(raw)
        if sources is None:
            return None
        analyzed[name] = sources
    return analyzed


def _selected_skipped(formats: dict[str, str], analyzed: dict[str, int] | None) -> list[str]:
    if analyzed is None:
        return list(formats)
    selected = Counter(formats.values())
    candidates = [
        path for path, source_format in formats.items()
        if analyzed.get(source_format, 0) < selected[source_format]
    ]
    return sorted(candidates or formats)


class _SourceCounts(NamedTuple):
    total: int
    by_format: dict[str, int] | None


def _jscpd_sources(report: Path) -> _SourceCounts:
    report_document = _required_object(
        _read_report(report), report, "expected a JSON object"
    )
    statistics = _required_object(
        report_document.get("statistics"), report, "statistics is not an object"
    )
    total = _required_object(
        statistics.get("total"),
        report,
        "statistics.total is not an object",
    )
    sources = total.get("sources")
    if isinstance(sources, bool) or not isinstance(sources, int):
        raise _no_completed(
            report, "statistics.total.sources is not an integer"
        )
    return _SourceCounts(sources, _format_sources(statistics.get("formats")))


@dataclass(frozen=True, kw_only=True)
class _CloneLimits:
    min_tokens: int
    max_bytes: int


@dataclass(frozen=True, kw_only=True)
class _CloneInputSelection:
    formats: dict[str, str]
    aliases: dict[str, str]
    eligible: Callable[[], int]


@dataclass(frozen=True, kw_only=True)
class _CloneCompletion:
    outcome: str
    execution: str = COMPLETED
    ratchet: RatchetResult | None = None
    diagnostics: Diagnostics | None = None
    reason: str | None = None


def _jscpd_command(
    binary: Path,
    inputs: dict[str, str],
    output: Path,
    config: Path,
    *,
    limits: _CloneLimits,
) -> list[str]:
    return [
        str(binary),
        "--config",
        str(config),
        "--min-tokens",
        str(limits.min_tokens),
        "--min-lines",
        str(MIN_LINES),
        "--max-size",
        str(limits.max_bytes),
        "--ignore",
        ".qg-never-match",
        "--no-gitignore",
        "--mode",
        "mild",
        "--format",
        ",".join(sorted(set(inputs.values()))),
        "--reporters",
        "json,sarif",
        "--output",
        str(output),
        "--fail-on-empty",
        "--no-tips",
        "--no-colors",
        "--",
        *inputs,
    ]


def _raise_jscpd_termination(
    result: RunResult, diagnostics: Diagnostics
) -> None:
    outcome = execution_outcome(result.execution)
    if outcome.completed:
        return
    if outcome.error:
        raise _CloneEvidenceError(
            f"cannot run jscpd: {result.error}",
            diagnostics=diagnostics,
            execution=outcome.name,
        )
    if outcome.budget:
        raise _CloneEvidenceError(
            "jscpd exceeded its 600 second budget",
            diagnostics=diagnostics,
            execution=outcome.name,
        )
    if outcome.signal:
        assert result.returncode is not None
        raise _CloneEvidenceError(
            f"jscpd terminated by signal {-result.returncode}",
            diagnostics=diagnostics,
            execution=outcome.name,
        )


def _raise_jscpd_failure(result: RunResult, diagnostics: Diagnostics) -> None:
    _raise_jscpd_termination(result, diagnostics)
    if result.returncode != 0:
        detail = result.stderr_text.strip() or result.stdout_text.strip()
        raise _CloneEvidenceError(
            f"jscpd failed (exit {result.returncode}): "
            f"{detail or 'no output'}",
            diagnostics=diagnostics,
        )


def _eligibility_command(command: list[str], output: Path, count: int) -> list[str]:
    flags = command[:command.index("--")]
    for name, value in (
        ("--min-tokens", "0"), ("--min-lines", "0"),
        ("--reporters", "json"), ("--output", str(output)),
    ):
        flags[flags.index(name) + 1] = value
    return [*flags, "--complexity", "--absolute", "--summary-top", str(count),
            *command[command.index("--"):]]


class _EligibilityRow(NamedTuple):
    path: str
    tokens: int
    format: str | None


def _eligibility_row[Value](row: Value, report: Path) -> _EligibilityRow:
    item = _required_object(row, report, "source eligibility row is not an object")
    path, count = item.get(PATH_FIELD), item.get(_TOKENS_FIELD)
    if not isinstance(path, str) or type(count) is not int or count < 0:
        raise _no_completed(report, "invalid source eligibility row")
    source_format = item.get(_FORMAT_FIELD)
    return _EligibilityRow(path, count, source_format if isinstance(source_format, str) else None)


def _eligibility_tokens[Value](
    files: list[Value], expected: dict[str, str], report: Path,
) -> dict[str, int]:
    tokens: dict[str, int] = {}
    for row in files:
        path, count, source_format = _eligibility_row(row, report)
        if path in tokens:
            raise _no_completed(report, "invalid source eligibility row")
        if path not in expected or expected[path] != source_format:
            raise _no_completed(report, f"unexpected source in eligibility inventory: {path}")
        tokens[path] = count
    return tokens


def _input_summary(report: Path, root: Path, inputs: dict[str, str]) -> dict[str, int]:
    report_document = _required_object(_read_report(report), report, "expected a JSON object")
    summary = _required_object(report_document.get(_SUMMARY_FIELD), report, "summary is not an object")
    files = summary.get("files")
    total_files = summary.get("totalFiles")
    if not isinstance(files, list) or type(total_files) is not int:
        raise _no_completed(report, "missing source eligibility inventory")
    expected = {str((root / path).resolve()): source_format for path, source_format in inputs.items()}
    tokens = _eligibility_tokens(files, expected, report)
    if total_files != len(inputs) or len(tokens) != len(inputs):
        raise _no_completed(report, "eligibility scan did not account for every selected input")
    return tokens


def _physical_lines(path: Path) -> int:
    raw = path.read_bytes()
    return raw.count(b"\n") + int(bool(raw) and not raw.endswith(b"\n"))


def _count_eligible(
    command: list[str], root: Path, output: Path, inputs: dict[str, str], min_tokens: int
) -> int:
    mark_step("jscpd input eligibility")
    child = run(
        _eligibility_command(command, output, len(inputs)), cwd=root, limits=RunLimits(budget_seconds=600)
    )
    _raise_jscpd_failure(child, child.diagnostics())
    tokens = _input_summary(output / "jscpd-complexity.json", root, inputs)
    return sum(tokens[str((root / path).resolve())] >= min_tokens
               and _physical_lines(root / path) >= MIN_LINES for path in inputs)


def _empty_jscpd_run(result: RunResult, sarif: Path, json_report: Path) -> bool:
    return (
        execution_outcome(result.execution).completed
        and result.returncode == 1
        and "jscpd analyzed no files (--fail-on-empty)" in result.stderr_text
        and "a reporter failed" not in result.stderr_text
        and sarif.is_file()
        and json_report.is_file()
    )


def _verify_empty_jscpd_run(
    result: RunResult, diagnostics: Diagnostics, clones: list[_Clone], json_report: Path,
) -> None:
    if clones or _jscpd_sources(json_report).total != 0:
        _raise_jscpd_failure(result, diagnostics)


def _run_jscpd(
    root: Path,
    binary: Path,
    formats: dict[str, str],
    min_tokens: int,
    max_bytes: int,
) -> tuple[list[_Clone], Diagnostics, str]:
    with temporary_directory(prefix="qg-clones-") as temporary:
        output = Path(temporary)
        config = output / "jscpd-config.json"
        mark_step("clone setup")
        inputs, aliases = _clone_inputs(root, output, formats)
        _write_clone_config(config, inputs)
        mark_step("clone command preparation")
        command = _jscpd_command(
            binary,
            inputs,
            output,
            config,
            limits=_CloneLimits(min_tokens=min_tokens, max_bytes=max_bytes)
        )
        mark_step("jscpd")
        result = run(command, cwd=root, limits=RunLimits(budget_seconds=600))
        diagnostics = result.diagnostics()
        sarif = output / "jscpd-report.sarif"
        json_report = output / "jscpd-report.json"
        empty = _empty_jscpd_run(result, sarif, json_report)
        if not empty:
            _raise_jscpd_failure(result, diagnostics)
        try:
            mark_step("clone report analysis")
            clones = _parse_reports(
                json_report,
                sarif,
                root,
                selection=_CloneInputSelection(
                    formats=formats,
                    aliases=aliases,
                    eligible=lambda: _count_eligible(command, root, output, inputs, min_tokens),
                ),
            )
            if empty:
                _verify_empty_jscpd_run(result, diagnostics, clones, json_report)
        except _CloneEvidenceError:
            raise
        except (OSError, UnsupportedError) as error:
            raise _CloneEvidenceError(
                str(error),
                diagnostics=diagnostics,
            ) from error
        return clones, diagnostics, result.execution


def _complete_clone_locations(clones: list[_Clone], selected: set[str]) -> bool:
    return all(clone.complete for clone in clones) and all(
        location.path in selected for clone in clones for location in clone.locations
    )


def _clone_finding(fingerprint: str, actual: list[_Clone], selected: set[str]) -> Finding:
    spans = _clone_spans(actual)
    locations = "; ".join(map(str, spans))
    return Finding(
        fingerprint, len(actual), locations,
        locations=spans if _complete_clone_locations(actual, selected) else None,
    )


def _clone_spans(clones: list[_Clone]) -> tuple[Location, ...]:
    return tuple(location for clone in clones for location in clone.locations)


def _clone_inputs(
    root: Path, output: Path, formats: dict[str, str],
) -> tuple[dict[str, str], dict[str, str]]:
    """Use temporary names for files whose jscpd basename mappings conflict."""
    by_name: dict[str, set[str]] = {}
    for path, source_format in formats.items():
        by_name.setdefault(Path(path).name, set()).add(source_format)
    inputs, aliases = {}, {}
    for index, (path, source_format) in enumerate(formats.items()):
        name = Path(path).name
        if len(by_name[name]) == 1:
            inputs[path] = source_format
            continue
        alias = f"source-{index}"
        while alias in by_name:
            alias += "-"
        target = output / alias
        _copy_clone_input(root, path, target)
        aliases[str(target)] = path
        aliases[alias] = path
        inputs[str(target)] = source_format
    return inputs, aliases


def _copy_clone_input(root: Path, path: str, target: Path) -> None:
    content = read_regular(root, path)
    if content is None:
        raise GateError(f"cannot copy clone input {path}: expected a regular file")
    try:
        target.write_bytes(content)
    except OSError as error:
        raise GateError(f"cannot copy clone input {path}: {error}") from error


def _write_clone_config(config: Path, inputs: dict[str, str]) -> None:
    formats: dict[str, set[str]] = {}
    for path, source_format in inputs.items():
        formats.setdefault(source_format, set()).add(Path(path).name)
    config.write_text(json.dumps({
        "formatsNames": {source_format: sorted(names) for source_format, names in formats.items()},
    }), encoding="utf-8")


def _parse_reports(
    json_report: Path,
    sarif: Path,
    root: Path,
    *,
    selection: _CloneInputSelection,
) -> list[_Clone]:
    if not sarif.is_file() or not json_report.is_file():
        raise _no_completed(json_report, f"jscpd wrote no report at {sarif} or {json_report}")
    _prove_source_count(json_report, selection.formats, selection.eligible)
    return _parse_sarif(sarif, root, selection.aliases)


def _prove_source_count(
    json_report: Path, formats: dict[str, str], eligible: Callable[[], int]
) -> None:
    sources, by_format = _jscpd_sources(json_report)
    if sources == len(formats):
        return
    skipped = _selected_skipped(formats, by_format)
    mismatch = _no_completed(
        json_report,
        f"analysed {sources} of {len(formats)} selected files; "
        f"not analysed: {', '.join(skipped)}",
    )
    try:
        expected = eligible()
    except (OSError, UnsupportedError) as error:
        if isinstance(error, _CloneEvidenceError) and _jscpd_interrupted(error.execution):
            raise
        raise UnsupportedError(f"{mismatch}; eligibility scan failed: {error}") from error
    if sources != expected:
        raise mismatch


def _clone_findings(clones: list[_Clone], files: list[str]) -> list[Finding]:
    occurrences: dict[str, list[_Clone]] = {}
    for clone in clones:
        occurrences.setdefault(clone.fingerprint, []).append(clone)
    selected = set(files)
    return [
        _clone_finding(fingerprint, occurrences[fingerprint], selected)
        for fingerprint in sorted(occurrences)
    ]


def _directive_lines(
    relative: str, source_bytes: bytes
) -> list[tuple[str, int, str]]:
    text = source_bytes.decode("utf-8", "replace")
    return [
        (relative, number, directive)
        for number, line in enumerate(text.splitlines(), 1)
        for directive in _IGNORE_DIRECTIVES
        if directive in line
    ]


def _directive_matches(root: Path, files: list[str]) -> list[tuple[str, int, str]]:
    matches: list[tuple[str, int, str]] = []
    for relative in files:
        report_document = read_regular(root, relative)
        if report_document is not None:
            matches.extend(_directive_lines(relative, report_document))
    return matches


def _refuse_directives(root: Path, files: list[str]) -> None:
    matches = _directive_matches(root, files)
    if not matches:
        return
    relative, line, directive = matches[0]
    count = len(matches)
    noun = "directive" if count == 1 else "directives"
    raise GateError(
        f"{relative}:{line}: {directive} is not allowed; a clone is accepted only "
        f"through a baseline entry with a reason (found {count} ignore {noun})"
    )


def _prepare_clones(
    root: Path, files: list[str]
) -> tuple[Path, None] | tuple[None, _CloneMeasurement]:
    try:
        mark_step("clone tool preparation")
        binary = _jscpd_binary()
        mark_step("clone source scan")
        _refuse_directives(root, files)
    except UnsupportedError as error:
        return None, _CloneMeasurement([], Diagnostics(), ERROR, str(error), unsupported=True)
    except GateError as error:
        return None, _CloneMeasurement([], Diagnostics(), ERROR, str(error), unsupported=False)
    return binary, None


def _clone_formats(languages: dict[str, str | None]) -> dict[str, str]:
    formats: dict[str, str] = {}
    for path, language in languages.items():
        source_format = _JSCPD_FORMAT_BY_LANGUAGE.get(language or "")
        if source_format is None:
            raise GateError(f"{path}: no jscpd format for inventory language {language!r}")
        formats[path] = source_format
    return formats


def _measure_clones(
    root: Path,
    languages: dict[str, str | None],
    min_tokens: int,
    max_bytes: int = DEFAULT_MAX_BYTES,
) -> _CloneMeasurement:
    files = list(languages)
    try:
        formats = _clone_formats(languages)
        prepared = _prepare_clones(root, files)
        if prepared[0] is None:
            return prepared[1]
        binary, _ = prepared
        clones, diagnostics, execution = _run_jscpd(
            root, binary, formats, min_tokens, max_bytes
        )
    except _CloneEvidenceError as error:
        return _CloneMeasurement(
            [],
            error.diagnostics or Diagnostics(),
            error.execution,
            str(error),
            unsupported=True,
        )
    except GateError as error:
        return _CloneMeasurement([], Diagnostics(), ERROR, str(error), unsupported=False)
    mark_step("clone findings")
    return _CloneMeasurement(
        _clone_findings(clones, files), diagnostics, execution
    )


def _jscpd_binary() -> Path:
    return tool_binary(_JSCPD)


def _jscpd_interrupted(execution: str) -> bool:
    outcome = execution_outcome(execution)
    return outcome.budget or outcome.signal


def _clone_outcome(measurement: _CloneMeasurement) -> str:
    if _jscpd_interrupted(measurement.execution):
        return "fail"
    return "unsupported" if measurement.unsupported else "error"


def _clone_result(
    check: CheckDef,
    start: float,
    *,
    completion: _CloneCompletion,
) -> CheckResult:
    return ratchet_result(
        check,
        start,
        completion.outcome,
        evidence=RatchetEvidence(
            execution=completion.execution,
            ratchet=completion.ratchet,
            diagnostics=completion.diagnostics,
            reason=completion.reason,
        ),
    )


def _print_clone_summary(prefix: str, findings: list[Finding]) -> None:
    if findings:
        noun = "clone" if len(findings) == 1 else "clones"
        print(
            f"{prefix}: {len(findings)} {noun} within baseline",
            flush=True,
        )
    else:
        print(f"{prefix}: 0 clones", flush=True)


def _clone_domain(entries: list[BaselineEntry], selected: list[str]) -> Domain:
    chosen = set(selected)
    subjects = [
        entry.subject
        for entry in entries
        if chosen.issuperset(entry.extras.get(BASELINE_FILES, ()))
    ]
    return Domain.of_subjects(subjects, "the selected files")


def _run_clones(context: AdapterContext) -> CheckResult:
    """Run the pinned detector over selected files and evaluate its complete clone report."""
    root, config = context.root, context.config
    check, prefix = context.check, context.prefix
    spec, start, selected, names = adapter_selection(context)
    if not selected:
        class_text = format_class_names(names)
        print(
            f"{prefix}: no files selected (classes: {class_text}); "
            "zero inputs is not a pass",
            file=sys.stderr,
        )
        return _clone_result(
            check,
            start,
            completion=_CloneCompletion(outcome="fail", reason=f"no files selected (classes: {class_text}); "
            "zero inputs is not a pass"),
        )
    assert isinstance(spec, _CloneSpec)
    measurement = _measure_clones(
        root,
        source_languages(root, selected, config, context.classes),
        spec.min_tokens,
        config.max_bytes,
    )
    return _finish_clones(
               check,
               start,
               prefix,
               measurement,
               selected=selected)


def _finish_clones(
    check: CheckDef,
    start: float,
    prefix: str,
    measurement: _CloneMeasurement,
    *,
    selected: list[str],
) -> CheckResult:
    if measurement.error is not None:
        return _clone_failure(check, start, prefix, measurement)
    try:
        mark_step("baseline loading")
        entries = load_check_baseline(check)
    except GateError as error:
        print(f"{prefix}: {error}", file=sys.stderr)
        return _clone_result(
            check,
            start,
            completion=_CloneCompletion(
                outcome=ERROR, execution=ERROR, diagnostics=measurement.diagnostics, reason=str(error)
            ),
        )
    return _clone_ratchet(
               check,
               measurement,
               entries,
               selected=selected,
               output=_CloneOutput(start=start, prefix=prefix))


@dataclass(frozen=True, kw_only=True)
class _CloneOutput:
    start: float
    prefix: str


def _clone_ratchet(
    check: CheckDef,
    measurement: _CloneMeasurement,
    entries: list[BaselineEntry],
    *,
    selected: list[str],
    output: _CloneOutput,
) -> CheckResult:
    mark_step("clone domain analysis")
    domain = _clone_domain(entries, selected)
    ratchet, failure = evaluate_ratchet(
        measurement.findings,
        entries,
        check,
        output.prefix,
        domain,
    )
    if ratchet is None:
        return _clone_result(
            check,
            output.start,
            completion=_CloneCompletion(
                outcome=failure or ERROR,
                execution=COMPLETED,
                diagnostics=measurement.diagnostics,
                reason=failure,
            ),
        )
    result = _clone_result(
        check,
        output.start,
        completion=_CloneCompletion(
            outcome=ratchet.outcome, ratchet=ratchet, diagnostics=measurement.diagnostics
        ),
    )
    if ratchet.satisfied:
        _print_clone_summary(output.prefix, measurement.findings)
    return result


def _clone_failure(check: CheckDef, start: float, prefix: str, measurement: _CloneMeasurement) -> CheckResult:
    reason = measurement.error
    assert reason is not None
    if execution_outcome(measurement.execution).budget:
        reason = budget_detail(reason, start, RATCHET_BUDGET_SECONDS)
    print(f"{prefix}: {reason}", file=sys.stderr)
    return _clone_result(
        check,
        start,
        completion=_CloneCompletion(
            outcome=_clone_outcome(measurement),
            execution=measurement.execution,
            diagnostics=measurement.diagnostics,
            reason=reason,
        ),
    )


ADAPTER = AdapterDescriptor(
    policy.AdapterName.CLONES,
    (_MIN_TOKENS_FIELD, "baseline"),
    _parse_spec,
    _run_clones,
    location_coverage="complete",
    subject_noun="clone",
    failure_wording=OCCURRENCE_FAILURE_WORDING,
    extras=("files",),
    runs_suite=False,
    measures="tree",
    layer=policy.INTERFACE_LAYER,
)
