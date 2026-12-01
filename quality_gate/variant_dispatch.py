"""Variant dispatch: one vocabulary declared once, and one reader per format.

Language readers yield functions and declared tables as owners. Each owner's
set is the string literals it treats as a vocabulary. Two owners that share
at least two literals belong to one finding, whose remedy is one declared
table read through one path.  A second rule reports a function
that guesses a format by trying two same-annotation readers in a fallback
chain.  A missing or invalid input is a configuration error, never a skipped
rule. Tree scans can ratchet reviewed findings against stable source identities.
"""
from __future__ import annotations

import itertools
import json
import sys
import time
from .gate_result import RatchetEvidence
from collections import Counter
from collections.abc import Callable, Iterator, Sequence
from dataclasses import dataclass, replace
from pathlib import Path

from . import static_findings
from .files import (
    DiffBase, select_files, diff_base, is_python_program, partition_languages, source_languages,
)
from .gate_result import (
    AdapterContext, CheckResult, load_check_baseline, evaluate_ratchet, ratchet_error, ratchet_result,
)
from .languages import (
    BASH, KIND_TABLE, PYTHON, LiteralUse, Owner as Owner, Trial, VariantShapes, is_native_test_path,
)
from .policy import CheckDef, ConfigError, GateError, ParsedSpec, baseline_path, optional_string
from .shape import CHANGED_SCOPE, SCOPES, TREE_SCOPE, Diff, diff_lines, touched
from .ratchet import Domain, Finding, FindingResult, Location
from .runner import mark_step

METRIC_VERSION = "variant-dispatch/1"
_VSD_HEADER = (
    'VSD variant-dispatch: {literals} are listed in {count} places: {places}\n'
    "Declare this vocabulary once, in one table, and read every per-variant "
    "difference through it."
)
_VOCABULARY_LITERAL = "vocabulary-literal"


@dataclass(frozen=True)
class _VariantSpec:
    scope: str
    base: str


@dataclass(frozen=True)
class _Candidate:
    """One finding and the source spans a changed-scope run may judge it by."""

    finding: Finding
    owners: tuple[Owner, ...]


_ShapeDriver = Callable[[Path, list[str]], VariantShapes]
_ShapeDrivers = Callable[[str | None], _ShapeDriver | None]
_TestSuites = Callable[[AdapterContext, str], frozenset[str]]


def parse_spec(
    raw: dict[str, object], root: Path, path: Path, full_key: str
) -> ParsedSpec:
    """Validate the comparison scope and optional vocabulary baseline for the adapter."""
    scope = optional_string(raw, "scope", TREE_SCOPE, path, full_key)
    if scope not in SCOPES:
        raise ConfigError(
            f"{path}: {full_key}.scope: expected one of {', '.join(SCOPES)}; "
            f"got {scope!r}"
        )
    spec = _VariantSpec(
        scope, optional_string(raw, "base", "HEAD", path, full_key)
    )
    baseline = baseline_path(raw, root, path, full_key)
    if baseline is not None and scope != TREE_SCOPE:
        raise ConfigError(f"{path}: {full_key}.baseline: expected scope = 'tree'")
    return ParsedSpec(
        spec, METRIC_VERSION, ("static",), threshold=0, baseline=baseline,
        diff_reference=spec.base if scope == CHANGED_SCOPE else None,
    )


def _linked_pairs(owners: list[Owner]) -> list[tuple[int, int]]:
    index: dict[str, list[int]] = {}
    for position, owner in enumerate(owners):
        for literal in owner.literals:
            index.setdefault(literal, []).append(position)
    pairs: Counter[tuple[int, int]] = Counter()
    for positions in index.values():
        pairs.update(itertools.combinations(positions, 2))
    return [pair for pair, count in pairs.items() if count >= 2]


def _root(parent: list[int], item: int) -> int:
    while parent[item] != item:
        parent[item] = parent[parent[item]]
        item = parent[item]
    return item


def _groups(owners: list[Owner]) -> list[list[Owner]]:
    parent = list(range(len(owners)))
    for first, second in _linked_pairs(owners):
        first_root, second_root = _root(parent, first), _root(parent, second)
        if first_root != second_root:
            parent[second_root] = first_root
    grouped: dict[int, list[Owner]] = {}
    for position, owner in enumerate(owners):
        grouped.setdefault(_root(parent, position), []).append(owner)
    return [group for group in grouped.values() if len(group) > 1]


def _shared_literals(group: list[Owner]) -> list[str]:
    counts = Counter(
        literal for owner in group for literal in owner.literals
    )
    return sorted(
        literal for literal, count in counts.items() if count >= 2
    )


def _vsd_finding(group: list[Owner]) -> Finding:
    shared = _shared_literals(group)
    ordered = sorted(
        group, key=lambda owner: (owner.path, owner.start_line, owner.name)
    )
    subject = _VSD_HEADER.format(
        literals=", ".join(json.dumps(value) for value in shared),
        count=len(ordered),
        places=", ".join(
            f"{owner.path}:{owner.start_line} {owner.name} ({owner.kind})"
            for owner in ordered
        ),
    )
    first = ordered[0]
    return Finding(
        subject,
        1,
        f"{first.path}:{first.start_line}",
        {"literals": shared, "owners": [
            {
                "path": owner.path,
                "line": owner.start_line,
                "name": owner.name,
                "kind": owner.kind,
                "literals": sorted(owner.literals),
            }
            for owner in ordered
        ]},
        tuple(
            Location(owner.path, owner.start_line, owner.end_line)
            for owner in ordered
        ),
    )


def _trial_finding(trial: Trial) -> Finding:
    span = trial.owner
    first, second, argument_text = trial.first, trial.second, trial.argument
    subject = (
        f"TRIAL variant-dispatch: {span.path}:{span.start_line} {span.name} "
        f"tries {first} then {second} on {argument_text}; select "
        "the reader from the table that names the formats, by the record's "
        "declared format, instead of trying each."
    )
    return Finding(
        subject,
        1,
        f"{span.path}:{span.start_line}",
        {
            "caller": span.name,
            "first": first,
            "second": second,
            "argument": argument_text,
        },
        (Location(span.path, span.start_line, span.end_line),),
    )


def _literal_candidate(use: LiteralUse, owner: Owner) -> _Candidate:
    location = Location(use.path, use.line, use.line)
    message = (
        f"{_VOCABULARY_LITERAL} variant-dispatch: {location} uses {json.dumps(use.literal)} "
        f"outside its owning table {owner.path}:{owner.start_line} {owner.name}. "
        "Read this value through its owning table."
    )
    return _Candidate(Finding(
        message, 1, str(location),
        {
            "code": _VOCABULARY_LITERAL,
            "literal": use.literal,
            "owner": {"path": owner.path, "line": owner.start_line, "name": owner.name},
            "message": message,
        },
        (location,),
        kind=_VOCABULARY_LITERAL,
    ), (owner,))


def _vocabulary_scope(path: str, production: dict[str, str]) -> str | None:
    language = production.get(path)
    if language is None:
        return None
    return path if language == BASH else ""


def _table_index(owners: list[Owner], production: dict[str, str]) -> dict[tuple[str, str], Owner]:
    index: dict[tuple[str, str], Owner] = {}
    for owner in owners:
        scope = _vocabulary_scope(owner.path, production)
        if owner.kind == KIND_TABLE and len(owner.literals) >= 2 and scope is not None:
            for literal in owner.literals:
                index.setdefault((scope, literal), owner)
    return index


def _literal_candidates(
    owners: list[Owner], uses: Sequence[LiteralUse], production: dict[str, str],
) -> list[_Candidate]:
    index = _table_index(owners, production)
    candidates = []
    for use in sorted(uses, key=lambda item: (item.path, item.line, item.literal)):
        scope = _vocabulary_scope(use.path, production)
        if scope is not None and (owner := index.get((scope, use.literal))) is not None:
            candidates.append(_literal_candidate(use, owner))
    return candidates


def _candidate_findings(
    owners: list[Owner], trials: Sequence[Trial]
) -> list[_Candidate]:
    candidates = [
        _Candidate(_vsd_finding(group), tuple(group))
        for group in _groups(owners)
    ]
    candidates.extend(
        _Candidate(_trial_finding(trial), (trial.owner,)) for trial in trials
    )
    return candidates


def _changed_candidates(
    spec: _VariantSpec, diff: Diff, candidates: list[_Candidate]
) -> list[_Candidate]:
    return [
        candidate for candidate in candidates
        if any(touched(spec, diff, span) for span in _candidate_spans(candidate))
    ]


def _candidate_spans(candidate: _Candidate) -> tuple[Owner | Location, ...]:
    return (*candidate.owners, *(candidate.finding.locations or ()))


def _selected_languages(context: AdapterContext, paths: list[str]) -> dict[str, str | None]:
    """Keep Python suffix and shebang selection independent of inventory settings."""
    classified = source_languages(context.root, paths, context.config, context.classes)
    for path, language in classified.items():
        if is_python_program(context.root, path):
            classified[path] = PYTHON
        elif language == PYTHON:
            classified[path] = None
    return classified


def _production_paths(paths: list[str], suites: frozenset[str]) -> Iterator[str]:
    return (path for path in paths if not is_native_test_path(path, suites))


def _read_shapes(
    context: AdapterContext, selected: list[str], driver_for: _ShapeDrivers, suites_for: _TestSuites,
) -> tuple[VariantShapes, dict[str, str]]:
    owners: list[Owner] = []
    trials: list[Trial] = []
    uses: list[LiteralUse] = []
    production: dict[str, str] = {}
    for language, paths in partition_languages(_selected_languages(context, selected)).items():
        driver = driver_for(language)
        if driver is None or language is None:
            continue
        shapes = driver(context.root, paths)
        owners.extend(shapes.owners)
        trials.extend(shapes.trials)
        uses.extend(shapes.uses)
        suites = suites_for(context, language)
        production.update(dict.fromkeys(_production_paths(paths, suites), language))
    owners.sort(key=lambda owner: (owner.path, owner.start_line, owner.name))
    return VariantShapes(owners, tuple(trials), tuple(uses)), production


def _measure(
    context: AdapterContext, driver_for: _ShapeDrivers, suites_for: _TestSuites,
) -> tuple[list[_Candidate], int, DiffBase | None]:
    spec = context.check.spec
    assert isinstance(spec, _VariantSpec)
    diff = None
    base = None
    if spec.scope == "changed":
        base = diff_base(
            context.root, spec.base, resolved=context.base_override
        )
        diff = diff_lines(context.root, base.commit)
    selected, _names = select_files(
        context.config, context.check, context.files, context.classes
    )
    shapes, production = _read_shapes(context, selected, driver_for, suites_for)
    candidates = _candidate_findings(shapes.owners, shapes.trials)
    candidates.extend(_literal_candidates(shapes.owners, shapes.uses, production))
    if diff is not None:
        candidates = _changed_candidates(spec, diff, candidates)
    return candidates, len(shapes.owners), base


def _variant_occurrence(candidate: _Candidate) -> static_findings.Occurrence:
    detail = candidate.finding.measurement or {}
    locations = candidate.finding.locations or ()
    identity: object = detail
    if "owners" in detail:
        identity = sorted(
            (owner.path, owner.name, owner.kind, tuple(sorted(owner.literals)))
            for owner in candidate.owners
        )
    elif candidate.finding.kind == _VOCABULARY_LITERAL:
        owner, = candidate.owners
        identity = (_VOCABULARY_LITERAL, detail["literal"], owner.path, owner.name)
    return static_findings.Occurrence(locations[0].path, identity, locations, detail)


def _individual_findings(candidates: list[_Candidate]) -> list[Finding]:
    findings = []
    literals: dict[str, Finding] = {}
    for candidate in candidates:
        finding = candidate.finding
        if finding.kind == _VOCABULARY_LITERAL:
            previous = literals.get(finding.subject)
            literals[finding.subject] = (
                finding if previous is None else replace(previous, value=previous.value + 1)
            )
        else:
            findings.append(finding)
    findings.extend(literals.values())
    return findings


def _finding_domain(candidates: list[_Candidate], *, tree_baseline: bool) -> tuple[list[Finding], Domain]:
    if tree_baseline:
        occurrences = map(_variant_occurrence, candidates)
        return static_findings.aggregate("variant", occurrences), Domain.all()
    findings = _individual_findings(candidates)
    subjects = [finding.subject for finding in findings]
    findings.sort(key=lambda finding: finding.subject)
    return findings, Domain.of_subjects(subjects, "the measured owners and vocabularies")


def _print_literal_violations(
    prefix: str, candidates: list[_Candidate], findings: list[FindingResult],
) -> None:
    violations = {row.subject for row in findings if not row.covered_by_baseline}
    for candidate in candidates:
        finding = candidate.finding
        if finding.kind == _VOCABULARY_LITERAL:
            if _variant_occurrence(candidate).subject("variant") in violations:
                print(f"{prefix}: {finding.subject}", file=sys.stderr)


def _finish(
    context: AdapterContext, check: CheckDef, start: float,
    measured: tuple[list[_Candidate], int, DiffBase | None],
) -> CheckResult:
    candidates, count, base = measured
    findings, domain = _finding_domain(candidates, tree_baseline=check.baseline is not None)
    ratchet, failure = evaluate_ratchet(
        findings, load_check_baseline(check), check, context.prefix, domain
    )
    measurement: dict[str, object] = {"owners": count}
    if base is not None:
        measurement["base"] = base.measurement()
    if ratchet is None:
        assert failure is not None
        return ratchet_result(
            check, start, failure, evidence=RatchetEvidence(measurement=measurement, reason=failure)
        )
    if ratchet.satisfied:
        print(
            f"{context.prefix}: {measurement['owners']} owners measured",
            flush=True,
        )
    if check.baseline is not None:
        _print_literal_violations(context.prefix, candidates, ratchet.findings)
    return ratchet_result(
        check,
        start,
        ratchet.outcome,
        evidence=RatchetEvidence(ratchet=ratchet, measurement=measurement),
    )


def run_variant_dispatch(
    context: AdapterContext, *, driver_for: _ShapeDrivers, suites_for: _TestSuites,
) -> CheckResult:
    """Check dispatch vocabularies, external literal uses, and trial conversions."""
    check = context.check
    start = time.monotonic()
    try:
        measured = _measure(context, driver_for, suites_for)
    except (GateError, ValueError, RecursionError) as error:
        result = ratchet_error(check, start, context.prefix, error)
        result.configuration_error = True
        return result
    mark_step("variant-dispatch rules")
    return _finish(context, check, start, measured)
