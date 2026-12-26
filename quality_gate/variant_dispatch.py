"""Variant dispatch: one vocabulary declared once, and one reader per format.

Language readers yield functions and declared tables as owners. Each owner's
set is the string literals it treats as a vocabulary. Two owners that share
at least two literals belong to one finding, whose remedy is one declared
table read through one path.  A second rule reports a function
that guesses a format by trying two same-annotation readers in a fallback
chain.  A missing or invalid input is a configuration error, never a skipped
rule. Tree scans identify findings against stable source identities.
"""
from __future__ import annotations

import itertools
import json
from collections import Counter, defaultdict
from collections.abc import Callable, Iterable, Mapping
from collections.abc import Set as AbstractSet
from dataclasses import replace
from functools import partial
from pathlib import Path
from types import MappingProxyType
from typing import Final

from . import languages, module_graph, policy, static_findings
from .guidance import AdapterGuidance
from .adapter_core import (
    AdapterContext, AdapterDescriptor, LanguageRegistry, ProfileRule, language_measurement,
    CatalogRule, refuse_language, run_readers,
)
from .files import partition_languages, select_files
from .gate_result import CheckResult, CheckRun, measurement_payload, ResultField
from .graph_evidence import DependencyGraph, Direction, Edge, ImportBinding
from .languages import Owner, VariantDriver, VariantShapes
from .module_graph import read_graph
from .policy import GateError, Layer, ParsedSpec, RawTable
from .thresholds import Finding, Location
from .runner import CheckDeadline
from .shape import CALLER_FIELD, FIRST_FIELD, SECOND_FIELD

METRIC_VERSION = "variant-dispatch/3"
_VSD_HEADER = (
    'VSD variant-dispatch: {literals} are listed in {count} places: {places}\n'
    "Declare this vocabulary once, in one table, and read every per-variant "
    "difference through it."
)
_VOCABULARY_LITERAL = "vocabulary-literal"
OWNER_FIELD: Final = "owner"
LITERALS_FIELD: Final = "literals"
_NO_LABELS: Mapping[str, str] = MappingProxyType({})

_VariantLanguages = Callable[[str], tuple[VariantDriver, languages.Language]]
_DependencyEdges = Callable[[AdapterContext], tuple[list[Edge], list[ImportBinding]]]


def _parse_spec(
    raw: RawTable, root: Path, path: Path, full_key: str
) -> ParsedSpec:
    """Return the fixed tree measurement of the adapter."""
    return ParsedSpec(None, METRIC_VERSION, ("static",), threshold=0)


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


def _owner_literals(literals: Iterable[str], labels: Mapping[str, str]) -> list[str]:
    return sorted({labels.get(literal, literal) for literal in literals})


def _shared_literals(
    group: list[Owner], labels: Mapping[str, str] = _NO_LABELS,
) -> list[str]:
    counts = Counter(
        literal for owner in group for literal in owner.literals
    )
    return _owner_literals(
        (literal for literal, count in counts.items() if count >= 2), labels,
    )


def _vsd_finding(group: list[Owner], labels: Mapping[str, str] = _NO_LABELS) -> Finding:
    shared = _shared_literals(group, labels)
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
        {LITERALS_FIELD: shared, ResultField.OWNERS: [
            {
                ResultField.PATH: owner.path,
                ResultField.LINE: owner.start_line,
                ResultField.NAME: owner.name,
                ResultField.KIND: owner.kind,
                LITERALS_FIELD: _owner_literals(owner.literals, labels),
            }
            for owner in ordered
        ]},
        tuple(
            Location(owner.path, owner.start_line, owner.end_line)
            for owner in ordered
        ),
        rule=f"{ADAPTER.name}/VSD",
    )


type _Definition = tuple[str, str]
type _Name = tuple[str, ...]
type _Production = dict[str, bool]


class _VocabularyReferences:
    """Follow imports between production files, each with whether its language sources its tables."""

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


class _DeclaredTables:
    """Find the declared table that owns a literal, and the calls that read a value through it."""

    def __init__(self, shapes: VariantShapes, references: _VocabularyReferences) -> None:
        self.references = references
        self.readers = shapes.readers
        self.by_literal: dict[tuple[bool, str], list[Owner]] = defaultdict(list)
        self.names: set[_Definition] = set()
        for owner in shapes.owners:
            if owner.table and owner.path in references.production:
                self.names.add((owner.path, owner.name))
                for literal in owner.literals:
                    self.by_literal[references.production[owner.path], literal].append(owner)

    def owner(self, path: str, literal: str) -> Owner | None:
        """Choose the table that the file at PATH can reach, its own one before another file's."""
        sourced = self.references.production[path]
        reachable = self.references.from_path(path)
        owners = self.by_literal.get((sourced, literal), [])
        candidates = owners if sourced else owners[:1]
        return min((owner for owner in candidates if owner.path in reachable),
                   key=lambda owner: owner.path != path, default=None)

    def read_through(self, path: str, callee: _Name, owner: Owner) -> bool:
        """Tell whether a call from PATH passes the literal to a function that reads its table."""
        reader = self.references.target(path, callee, self.readers.keys()) if callee else None
        return reader is not None and any(
            self.references.target(reader[0], name, self.names) == (owner.path, owner.name)
            for name in self.readers[reader]
        )


def _literal_candidates(
    shapes: VariantShapes, production: _Production, dependencies: tuple[list[Edge], list[ImportBinding]],
) -> list[Finding]:
    edges, bindings = dependencies
    tables = _DeclaredTables(shapes, _VocabularyReferences(edges, bindings, production))
    candidates = []
    for use in sorted(shapes.uses, key=lambda item: (item.path, item.line, item.literal)):
        owner = tables.owner(use.path, use.literal)
        if owner is not None and not tables.read_through(use.path, use.callee, owner):
            location = Location(use.path, use.line, use.line)
            literal = shapes.label(use.literal)
            message = (
                f"{_VOCABULARY_LITERAL} variant-dispatch: {location} uses {json.dumps(literal)} "
                f"outside its owning table {owner.path}:{owner.start_line} {owner.name}. "
                "Read this value through its owning table."
            )
            candidates.append(Finding(
                message, 1, str(location),
                {
                    static_findings.DIAGNOSTIC_CODE_FIELD: _VOCABULARY_LITERAL,
                    "literal": literal,
                    OWNER_FIELD: {
                        ResultField.PATH: owner.path, ResultField.LINE: owner.start_line,
                        ResultField.NAME: owner.name,
                    },
                    "message": message,
                },
                (location,),
                kind=_VOCABULARY_LITERAL,
                rule=f"{ADAPTER.name}/{_VOCABULARY_LITERAL}",
            ))
    return candidates


def _candidate_findings(shapes: VariantShapes) -> list[Finding]:
    candidates = [_vsd_finding(group, shapes.labels) for group in _groups(shapes.owners)]
    for trial in shapes.trials:
        span = trial.owner
        first, second, argument_text = trial.first, trial.second, trial.argument
        subject = (
            f"TRIAL variant-dispatch: {span.path}:{span.start_line} {span.name} "
            f"tries {first} then {second} on {argument_text}; select "
            "the reader from the table that names the formats, by the record's "
            "declared format, instead of trying each."
        )
        candidates.append(Finding(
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
        ))
    return candidates


def _measure(
    context: AdapterContext, language_for: _VariantLanguages,
    edges_for: _DependencyEdges,
) -> tuple[list[Finding], int]:
    selected, _names = select_files(
        context.config, context.check, context.files, context.classes, context.language_drivers,
    )
    shapes = VariantShapes()

    def read(
        _language: str, reader: tuple[VariantDriver, languages.Language], paths: list[str],
    ) -> Iterable[tuple[str, bool]]:
        driver, record = reader
        shapes.read(context, paths, driver, record)
        return dict.fromkeys(paths, record.sourced_tables).items()

    production: _Production = dict(run_readers(
        partition_languages(context.registered_languages(selected)), language_for, read,
        missing=refuse_language,
    ))
    shapes.owners.sort(key=lambda owner: (owner.path, owner.start_line, owner.name))
    candidates = _candidate_findings(shapes)
    if shapes.uses and any(owner.table for owner in shapes.owners):
        candidates.extend(_literal_candidates(shapes, production, edges_for(context)))
    return candidates, len(shapes.owners)


def _finish(
    run: CheckRun,
    measured: tuple[list[Finding], int],
) -> CheckResult:
    candidates, count = measured
    findings = []
    literals: dict[str, Finding] = {}
    for finding in candidates:
        if finding.kind == _VOCABULARY_LITERAL:
            previous = literals.get(finding.subject)
            literals[finding.subject] = (
                finding if previous is None else replace(previous, value=previous.value + 1)
            )
        else:
            findings.append(finding)
    findings.extend(literals.values())
    findings.sort(key=lambda finding: finding.subject)
    evaluation, failure = run.evaluate(findings)
    measurement: dict[str, int] = {ResultField.OWNERS: count}
    if evaluation is None:
        assert failure is not None
        return run.measured(failure, measurement=measurement_payload(measurement), reason=failure)
    result = run.measured(
        evaluation.outcome, evaluation=evaluation, measurement=measurement_payload(measurement),
    )
    result.summary = f"{count} owners measured"
    if evaluation.satisfied:
        print(
            f"{run.prefix}: {count} owners measured",
            flush=True,
        )
    return result


def _run_variant_dispatch(
    context: AdapterContext,
) -> CheckResult:
    """Check dispatch vocabularies, external literal uses, and trial conversions."""
    run = CheckRun(context.check, context.prefix)
    try:
        language_for = partial(_variant_language, context.language_drivers)
        measured = _measure(context, language_for, _variant_edges)
    except (GateError, ValueError, RecursionError) as error:
        return run.misconfigured(error)
    CheckDeadline.mark("variant-dispatch rules")
    return _finish(run, measured)


def _variant_language(
    registry: LanguageRegistry, language: str,
) -> tuple[VariantDriver, languages.Language]:
    read: VariantDriver = language_measurement(registry, "variant_shapes", language)
    return read, languages.Languages(registry)[language]


def _variant_edges(
    context: AdapterContext,
) -> tuple[list[Edge], list[ImportBinding]]:
    sources = context.registered_languages(context.files)
    extraction = read_graph(context, sources, module_graph.GraphExecution(
        evidence_dir=context.evidence_dir, budget=policy.CHECK_BUDGET_SECONDS,
        drivers=context.language_drivers,
    ))
    kinds = {"import", "require", "deferred-require", "source"}
    return [edge for edge in extraction.edges if edge.kind in kinds], extraction.evidence.bindings


ADAPTER = AdapterDescriptor(
    "variant_dispatch",
    (),
    _parse_spec,
    _run_variant_dispatch,
    location_coverage="complete",
    runs_suite=False,
    judges_tests=False,
    judges_non_code=False,
    measures="tree",
    profile_rule=ProfileRule(0, "variant_shapes", required=True, coverage_priority=27),
    layer=Layer.INTERFACE,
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
    rules=CatalogRule.catalog(("python", "lisp", "bash"), "VSD", "TRIAL", _VOCABULARY_LITERAL),
)
