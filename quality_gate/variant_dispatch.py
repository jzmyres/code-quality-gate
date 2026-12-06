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
from collections import Counter, defaultdict
from collections.abc import Callable, Iterator, Sequence
from collections.abc import Set as AbstractSet
from dataclasses import dataclass, replace
from functools import partial
from pathlib import Path
from typing import Final

from . import languages, module_graph, policy, python_lang, static_findings
from .adapter_core import AdapterContext, AdapterDescriptor, LanguageRegistry, ProfileRule
from .files import (
    DiffBase,
    diff_base,
    is_python_program,
    partition_languages,
    select_files,
    source_languages,
)
from .gate_result import (
    OWNERS_FIELD,
    measurement_payload,
    KIND_FIELD,
    LINE_FIELD,
    NAME_FIELD,
    PATH_FIELD,
    CheckResult,
    RatchetEvidence,
    evaluate_ratchet,
    load_check_baseline,
    ratchet_error,
    ratchet_result,
)
from .graph_evidence import Edge
from .languages import (
    BASH,
    KIND_TABLE,
    LISP,
    PYTHON,
    LiteralUse,
    TableReader,
    Trial,
    VariantShapes,
    is_native_test_path,
)
from .languages import (
    Owner as Owner,
)
from .languages import shape_suites as _shape_suites
from .module_graph import ImportBinding, edge_driver, graph_languages, read_graph
from .policy import CheckDef, ConfigError, GateError, ParsedSpec, RawTable, baseline_path, optional_string
from .ratchet import Domain, Finding, FindingResult, Location
from .runner import mark_step
from .shape import (
    CALLER_FIELD,
    CHANGED_SCOPE,
    FIRST_FIELD,
    SCOPES,
    SECOND_FIELD,
    TREE_SCOPE,
    Diff,
    diff_lines,
    touched,
)

METRIC_VERSION = "variant-dispatch/3"
_FAMILY = "variant"
_VSD_HEADER = (
    'VSD variant-dispatch: {literals} are listed in {count} places: {places}\n'
    "Declare this vocabulary once, in one table, and read every per-variant "
    "difference through it."
)
_VOCABULARY_LITERAL = "vocabulary-literal"
OWNER_FIELD: Final = "owner"
LITERALS_FIELD: Final = "literals"

FIXED_POSITIONS = {
    LISP: {
        "arg0": frozenset({
            "require", "featurep", "provide", "executable-find", "call-process", "process-file",
        }),
        "arg1": frozenset({"declare-function"}),
        "arg2": frozenset({"start-process", "start-file-process", "call-process-region"}),
        "data": frozenset({"message", "error", "user-error", "format", "warn"}),
        "signal-data": frozenset({"signal"}),
        "keywords": frozenset({"make-process", "make-network-process", "start-process"}),
        "argv": frozenset({"make-process"}),
        "columns": frozenset({"tabulated-list-format"}),
        "sort-key": frozenset({"tabulated-list-sort-key"}),
    },
    PYTHON: {
        "message": frozenset({"print", "builtins.print"}),
        "logging": frozenset({
            "debug", "info", "warning", "warn", "error", "exception", "critical", "fatal", "log",
        }),
        "logger": frozenset({"logging.getLogger", "logging.Logger", "logging.LoggerAdapter"}),
    },
    BASH: {
        "source-file": frozenset({"source", "."}),
        "message": frozenset({"echo", "printf", "logger"}),
        "command": frozenset({"command", "exec"}),
    },
}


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
_DependencyEdges = Callable[[AdapterContext], tuple[list[Edge], list[ImportBinding]]]


def _parse_spec(
    raw: RawTable, root: Path, path: Path, full_key: str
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
        {LITERALS_FIELD: shared, OWNERS_FIELD: [
            {
                PATH_FIELD: owner.path,
                LINE_FIELD: owner.start_line,
                NAME_FIELD: owner.name,
                KIND_FIELD: owner.kind,
                LITERALS_FIELD: sorted(owner.literals),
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
            CALLER_FIELD: span.name,
            FIRST_FIELD: first,
            SECOND_FIELD: second,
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
            python_lang.DIAGNOSTIC_CODE_FIELD: _VOCABULARY_LITERAL,
            "literal": use.literal,
            OWNER_FIELD: {PATH_FIELD: owner.path, LINE_FIELD: owner.start_line, NAME_FIELD: owner.name},
            "message": message,
        },
        (location,),
        kind=_VOCABULARY_LITERAL,
    ), (owner,))


type _TableIndex = dict[tuple[bool, str], list[Owner]]


def _table_index(owners: list[Owner], production: dict[str, str]) -> tuple[_TableIndex, set[_Definition]]:
    index: _TableIndex = defaultdict(list)
    tables: set[_Definition] = set()
    for owner in owners:
        if owner.kind == KIND_TABLE and owner.path in production:
            shell = production[owner.path] == BASH
            tables.add((owner.path, owner.name))
            for literal in owner.literals:
                index[shell, literal].append(owner)
    return index, tables


type _Definition = tuple[str, str]
type _Name = tuple[str, ...]


class _VocabularyReferences:
    def __init__(self, edges: list[Edge], bindings: list[ImportBinding], production: dict[str, str]) -> None:
        self.production = production
        self.outgoing: dict[str, set[str]] = defaultdict(set)
        self.bindings: dict[str, list[ImportBinding]] = defaultdict(list)
        self.reachable: dict[str, set[str]] = {}
        for edge in edges:
            self.outgoing[edge.source].add(edge.target)
        for binding in bindings:
            self.bindings[binding.source].append(binding)

    def from_path(self, path: str) -> set[str]:
        """Find the source itself and all paths reached by following dependency edges."""
        if path not in self.reachable:
            reached = {path}
            pending = [path]
            while pending:
                new = self.outgoing[pending.pop()] - reached
                reached.update(new)
                pending.extend(new)
            self.reachable[path] = reached
        return self.reachable[path]

    def _python_targets(
        self, path: str, parts: _Name, definitions: AbstractSet[_Definition],
    ) -> set[_Definition]:
        pending = [(path, parts)]
        visited = set(pending)
        targets = set()
        for source, name in pending:
            key = (source, ".".join(name))
            if key in definitions:
                targets.add(key)
                continue
            for _, target, prefix, imported in self.bindings[source]:
                length = len(prefix)
                reference = (target, imported + name[length:])
                if name[:length] == prefix and reference not in visited:
                    visited.add(reference)
                    pending.append(reference)
        return targets

    def target(self, path: str, parts: _Name, definitions: AbstractSet[_Definition]) -> _Definition | None:
        """Resolve an unambiguous callable or table name in the given namespace."""
        if self.production.get(path) == PYTHON:
            targets = self._python_targets(path, parts, definitions)
        else:
            local = (path, parts[0])
            if local in definitions:
                return local
            targets = {(source, parts[0]) for source in self.from_path(path)} & definitions
        return next(iter(targets)) if len(targets) == 1 else None


def _owning_table(use: LiteralUse, index: _TableIndex, references: _VocabularyReferences) -> Owner | None:
    language = references.production.get(use.path)
    if language is None:
        return None
    owners = index.get((language == BASH, use.literal), [])
    if language != BASH:
        return next(iter(owners), None)
    reachable = references.from_path(use.path)
    return min((owner for owner in owners if owner.path in reachable),
               key=lambda owner: owner.path != use.path, default=None)


def _through_table(
    use: LiteralUse, owner: Owner, references: _VocabularyReferences,
    readers: dict[_Definition, frozenset[_Name]], tables: set[_Definition],
) -> bool:
    if not use.callee or (callee := references.target(use.path, use.callee, readers.keys())) is None:
        return False
    table = (owner.path, owner.name)
    return any(
        references.target(callee[0], name, tables) == table
        for name in readers[callee]
    )


def _literal_candidates(
    shapes: VariantShapes, production: dict[str, str], dependencies: tuple[list[Edge], list[ImportBinding]],
) -> list[_Candidate]:
    index, tables = _table_index(shapes.owners, production)
    edges, bindings = dependencies
    references = _VocabularyReferences(edges, bindings, production)
    readers = {(reader.path, reader.name): reader.reads for reader in shapes.readers}
    candidates = []
    for use in sorted(shapes.uses, key=lambda item: (item.path, item.line, item.literal)):
        owner = _owning_table(use, index, references)
        if owner is None or owner.path not in references.from_path(use.path):
            continue
        if not _through_table(use, owner, references, readers, tables):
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
    readers: list[TableReader] = []
    production: dict[str, str] = {}
    for language, paths in partition_languages(_selected_languages(context, selected)).items():
        driver = driver_for(language)
        if driver is None or language is None:
            continue
        shapes = driver(context.root, paths)
        owners.extend(shapes.owners)
        trials.extend(shapes.trials)
        uses.extend(shapes.uses)
        readers.extend(shapes.readers)
        suites = suites_for(context, language)
        production.update(dict.fromkeys(_production_paths(paths, suites), language))
    owners.sort(key=lambda owner: (owner.path, owner.start_line, owner.name))
    return VariantShapes(owners, tuple(trials), tuple(uses), tuple(readers)), production


def _measure(
    context: AdapterContext, driver_for: _ShapeDrivers, suites_for: _TestSuites,
    edges_for: _DependencyEdges,
) -> tuple[list[_Candidate], int, DiffBase | None]:
    spec = context.check.spec
    assert isinstance(spec, _VariantSpec)
    diff = None
    base = None
    if spec.scope == CHANGED_SCOPE:
        base = diff_base(
            context.root, spec.base, resolved=context.base_override
        )
        diff = diff_lines(context.root, base.commit)
    selected, _names = select_files(
        context.config, context.check, context.files, context.classes
    )
    shapes, production = _read_shapes(context, selected, driver_for, suites_for)
    candidates = _candidate_findings(shapes.owners, shapes.trials)
    if shapes.uses and any(owner.kind == KIND_TABLE for owner in shapes.owners):
        candidates.extend(_literal_candidates(shapes, production, edges_for(context)))
    if diff is not None:
        candidates = _changed_candidates(spec, diff, candidates)
    return candidates, len(shapes.owners), base


def _variant_occurrence(candidate: _Candidate) -> static_findings.Occurrence:
    detail = candidate.finding.measurement or {}
    locations = candidate.finding.locations or ()
    identity: static_findings.FindingIdentity = detail
    if OWNERS_FIELD in detail:
        identity = sorted(
            (owner.path, owner.name, owner.kind, tuple(sorted(owner.literals)))
            for owner in candidate.owners
        )
    elif candidate.finding.kind == _VOCABULARY_LITERAL:
        owner, = candidate.owners
        identity = (_VOCABULARY_LITERAL, str(detail["literal"]), owner.path, owner.name)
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
        return static_findings.aggregate(_FAMILY, occurrences), Domain.all()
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
            if _variant_occurrence(candidate).subject(_FAMILY) in violations:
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
    measurement: dict[str, int | dict[str, str]] = {OWNERS_FIELD: count}
    if base is not None:
        measurement["base"] = base.measurement()
    if ratchet is None:
        assert failure is not None
        return ratchet_result(
            check, start, failure,
            evidence=RatchetEvidence(measurement=measurement_payload(measurement), reason=failure),
        )
    if ratchet.satisfied:
        print(
            f"{context.prefix}: {count} owners measured",
            flush=True,
        )
    if check.baseline is not None:
        _print_literal_violations(context.prefix, candidates, ratchet.findings)
    return ratchet_result(
        check,
        start,
        ratchet.outcome,
        evidence=RatchetEvidence(ratchet=ratchet, measurement=measurement_payload(measurement)),
    )


def _run_variant_dispatch(
    context: AdapterContext,
) -> CheckResult:
    """Check dispatch vocabularies, external literal uses, and trial conversions."""
    check = context.check
    start = time.monotonic()
    try:
        driver_for = partial(_variant_driver, context.language_drivers)
        measured = _measure(context, driver_for, _shape_suites, _variant_edges)
    except (GateError, ValueError, RecursionError) as error:
        result = ratchet_error(check, start, context.prefix, error)
        result.configuration_error = True
        return result
    mark_step("variant-dispatch rules")
    return _finish(context, check, start, measured)


def _variant_driver(
    registry: LanguageRegistry, language: str | None,
) -> Callable[[Path, list[str]], languages.VariantShapes] | None:
    if language not in registry:
        return None
    return languages.driver(languages.language_records(registry), "variant_shapes", language,
                            lambda driver: driver.variant_shapes)


def _variant_edges(
    context: AdapterContext,
) -> tuple[list[module_graph.Edge], list[module_graph.ImportBinding]]:
    sources = graph_languages(context, context.files)
    bindings: list[module_graph.ImportBinding] = []
    python_edges = partial(python_lang.measure_edges, bindings=bindings)

    native_edges = edge_driver(context.language_drivers)

    def driver_for(language: str | None) -> module_graph.EdgeDriver:
        return python_edges if language == languages.PYTHON else native_edges(language)

    extraction = read_graph(context, sources, module_graph.GraphExecution(
        evidence_dir=context.evidence_dir, budget=policy.RATCHET_BUDGET_SECONDS, driver_for=driver_for,
    ))
    kinds = {"import", "require", "deferred-require", "source"}
    return [edge for edge in extraction.edges if edge.kind in kinds], bindings


ADAPTER = AdapterDescriptor(
    policy.AdapterName.VARIANT_DISPATCH,
    ("scope", "base", "baseline"),
    _parse_spec,
    _run_variant_dispatch,
    location_coverage="complete",
    runs_suite=False,
    measures="tree",
    profile_rule=ProfileRule(0, "variant_shapes", required=True, coverage_priority=27, detector=True),
    layer=policy.INTERFACE_LAYER,
    relocatable_subject_family=_FAMILY,
)
