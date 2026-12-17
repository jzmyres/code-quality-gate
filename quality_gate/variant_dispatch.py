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
import time
from collections import Counter, defaultdict
from collections.abc import Callable, Sequence
from collections.abc import Set as AbstractSet
from dataclasses import dataclass, replace
from functools import partial
from pathlib import Path
from typing import Final

from . import languages, module_graph, policy, static_findings
from .guidance import AdapterGuidance
from .adapter_core import (
    AdapterContext, AdapterDescriptor, LanguageRegistry, ProfileRule, language_measurement,
    catalog_rules,
)
from .files import (
    DiffBase,
    diff_base,
    partition_languages,
    select_files,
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
    configuration_error,
    evaluate_ratchet,
    ratchet_result,
)
from .graph_evidence import DependencyGraph, Direction, Edge, ImportBinding
from .languages import (
    KIND_TABLE,
    LiteralUse,
    TableReader,
    TableScope,
    Trial,
    VariantDriver,
    VariantShapes,
)
from .languages import (
    Owner as Owner,
)
from .module_graph import edge_driver, read_graph
from .policy import CheckDef, ConfigError, GateError, ParsedSpec, RawTable, optional_string
from .ratchet import Finding, Location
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
_VSD_HEADER = (
    'VSD variant-dispatch: {literals} are listed in {count} places: {places}\n'
    "Declare this vocabulary once, in one table, and read every per-variant "
    "difference through it."
)
_VOCABULARY_LITERAL = "vocabulary-literal"
OWNER_FIELD: Final = "owner"
LITERALS_FIELD: Final = "literals"

@dataclass(frozen=True)
class _VariantSpec:
    scope: str
    base: str


@dataclass(frozen=True)
class _Candidate:
    """One finding and the source spans a changed-scope run may judge it by."""

    finding: Finding
    owners: tuple[Owner, ...]


_VariantLanguages = Callable[[str], tuple[VariantDriver, languages.Language]]
_DependencyEdges = Callable[[AdapterContext], tuple[list[Edge], list[ImportBinding]]]


def _parse_spec(
    raw: RawTable, root: Path, path: Path, full_key: str
) -> ParsedSpec:
    """Validate the comparison scope for the adapter."""
    scope = optional_string(raw, "scope", TREE_SCOPE, path, full_key)
    if scope not in SCOPES:
        raise ConfigError(
            f"{path}: {full_key}.scope: expected one of {', '.join(SCOPES)}; "
            f"got {scope!r}"
        )
    spec = _VariantSpec(
        scope, optional_string(raw, "base", "HEAD", path, full_key)
    )
    return ParsedSpec(
        spec, METRIC_VERSION, ("static",), threshold=0,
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
        rule=f"{ADAPTER.name}/VSD",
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
        rule=f"{ADAPTER.name}/TRIAL",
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
            static_findings.DIAGNOSTIC_CODE_FIELD: _VOCABULARY_LITERAL,
            "literal": use.literal,
            OWNER_FIELD: {PATH_FIELD: owner.path, LINE_FIELD: owner.start_line, NAME_FIELD: owner.name},
            "message": message,
        },
        (location,),
        kind=_VOCABULARY_LITERAL,
        rule=f"{ADAPTER.name}/{_VOCABULARY_LITERAL}",
    ), (owner,))


type _TableIndex = dict[tuple[TableScope, str], list[Owner]]
type _Production = dict[str, TableScope]


def _table_index(owners: list[Owner], production: _Production) -> tuple[_TableIndex, set[_Definition]]:
    index: _TableIndex = defaultdict(list)
    tables: set[_Definition] = set()
    for owner in owners:
        if owner.kind == KIND_TABLE and owner.path in production:
            tables.add((owner.path, owner.name))
            for literal in owner.literals:
                index[production[owner.path], literal].append(owner)
    return index, tables


type _Definition = tuple[str, str]
type _Name = tuple[str, ...]


class _VocabularyReferences:
    def __init__(self, edges: list[Edge], bindings: list[ImportBinding], production: _Production) -> None:
        self.production = production
        self.graph = DependencyGraph(edges)
        self.bindings: dict[str, list[ImportBinding]] = defaultdict(list)
        self.reachable: dict[str, set[str]] = {}
        for binding in bindings:
            self.bindings[binding.source].append(binding)

    def from_path(self, path: str) -> set[str]:
        """Find the source itself and all paths reached by following dependency edges."""
        if path not in self.reachable:
            self.reachable[path] = self.graph.reachable([path], Direction.FORWARD)
        return self.reachable[path]

    def _binding_targets(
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
        if self.bindings.get(path):
            targets = self._binding_targets(path, parts, definitions)
        else:
            name = ".".join(parts)
            local = (path, name)
            if local in definitions:
                return local
            targets = {(source, name) for source in self.from_path(path)} & definitions
        return next(iter(targets)) if len(targets) == 1 else None


def _owning_table(use: LiteralUse, index: _TableIndex, references: _VocabularyReferences) -> Owner | None:
    scope = references.production[use.path]
    owners = index.get((scope, use.literal), [])
    if scope == TableScope.REPOSITORY:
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
    shapes: VariantShapes, production: _Production, dependencies: tuple[list[Edge], list[ImportBinding]],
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


def _read_shapes(
    context: AdapterContext, selected: list[str], language_for: _VariantLanguages,
) -> tuple[VariantShapes, _Production]:
    owners: list[Owner] = []
    trials: list[Trial] = []
    uses: list[LiteralUse] = []
    readers: list[TableReader] = []
    production: _Production = {}
    for language, paths in partition_languages(languages.registered_languages(context, selected)).items():
        read, record = language_for(language)
        shapes = read(context.root, paths, defaultdict(frozenset, record.fixed_positions or {}))
        owners.extend(shapes.owners)
        trials.extend(shapes.trials)
        uses.extend(shapes.uses)
        readers.extend(shapes.readers)
        production.update(dict.fromkeys(paths, record.table_scope))
    owners.sort(key=lambda owner: (owner.path, owner.start_line, owner.name))
    return VariantShapes(owners, tuple(trials), tuple(uses), tuple(readers)), production


def _measure(
    context: AdapterContext, language_for: _VariantLanguages,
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
        context.config, context.check, context.files, context.classes, context.language_drivers,
    )
    shapes, production = _read_shapes(context, selected, language_for)
    candidates = _candidate_findings(shapes.owners, shapes.trials)
    if shapes.uses and any(owner.kind == KIND_TABLE for owner in shapes.owners):
        candidates.extend(_literal_candidates(shapes, production, edges_for(context)))
    if diff is not None:
        candidates = _changed_candidates(spec, diff, candidates)
    return candidates, len(shapes.owners), base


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


def _finding_domain(candidates: list[_Candidate]) -> list[Finding]:
    findings = _individual_findings(candidates)
    findings.sort(key=lambda finding: finding.subject)
    return findings


def _finish(
    context: AdapterContext, check: CheckDef, start: float,
    measured: tuple[list[_Candidate], int, DiffBase | None],
) -> CheckResult:
    candidates, count, base = measured
    findings = _finding_domain(candidates)
    ratchet, failure = evaluate_ratchet(findings, check, context.prefix)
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
        language_for = partial(_variant_language, context.language_drivers)
        measured = _measure(context, language_for, _variant_edges)
    except (GateError, ValueError, RecursionError) as error:
        return configuration_error(check, start, context.prefix, error)
    mark_step("variant-dispatch rules")
    return _finish(context, check, start, measured)


def _variant_language(
    registry: LanguageRegistry, language: str,
) -> tuple[VariantDriver, languages.Language]:
    read: VariantDriver = language_measurement(registry, "variant_shapes", language)
    return read, languages.language_records(registry)[language]


def _variant_edges(
    context: AdapterContext,
) -> tuple[list[Edge], list[ImportBinding]]:
    sources = languages.registered_languages(context, context.files)
    extraction = read_graph(context, sources, module_graph.GraphExecution(
        evidence_dir=context.evidence_dir, budget=policy.RATCHET_BUDGET_SECONDS,
        driver_for=edge_driver(context.language_drivers),
    ))
    kinds = {"import", "require", "deferred-require", "source"}
    return [edge for edge in extraction.edges if edge.kind in kinds], extraction.evidence.bindings


ADAPTER = AdapterDescriptor(
    "variant_dispatch",
    ("scope", "base"),
    _parse_spec,
    _run_variant_dispatch,
    location_coverage="complete",
    runs_suite=False,
    judges_tests=False,
    judges_non_code=False,
    measures="tree",
    profile_rule=ProfileRule(0, "variant_shapes", required=True, coverage_priority=27),
    layer=policy.INTERFACE_LAYER,
    guidance=AdapterGuidance(
        principle="Give each variant vocabulary one definition and route decisions through it.",
        fixes=(
            "Remove unnecessary variants or collapse branches that share the same behavior.",
            "Declare the vocabulary in one table or exhaustive dispatch and have callers use it.",
            "Make unknown values fail explicitly at the boundary.",
        ),
        refused=(
            "Repeating the same variant tests across scattered conditionals.",
            "Using a silent default to hide a missing case.",
        ),
    ),
    rules=catalog_rules(("python", "lisp", "bash"), "VSD", "TRIAL", _VOCABULARY_LITERAL),
)
