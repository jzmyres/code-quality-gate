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
from collections.abc import Callable, Iterable, Iterator, Mapping
from collections.abc import Set as AbstractSet
from dataclasses import dataclass, replace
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
from .shape import FIRST_FIELD, SECOND_FIELD

CALLER_FIELD: Final = "caller"

METRIC_VERSION = "variant-dispatch/3"
_VSD_HEADER = (
    'VSD variant-dispatch: {literals} are listed in {count} places: {places}\n'
    "Declare this vocabulary once, in one table, and read every per-variant "
    "difference through it."
)
_VOCABULARY_LITERAL = "vocabulary-literal"
_VARIANT_USE = "variant-use"
_SHARED_STEPS = "shared-steps"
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

    def __init__(
        self,
        edges: list[Edge],
        bindings: list[ImportBinding],
        production: _Production,
        *,
        symbol_imports: AbstractSet[str] | None = None,
    ) -> None:
        self.production = production
        self.graph = DependencyGraph(edges)
        self.direct: dict[str, set[str]] = defaultdict(set)
        for edge in edges:
            if edge.kind != "deferred-require":
                self.direct[edge.source].add(edge.target)
        self.bindings: dict[str, list[ImportBinding]] = defaultdict(list)
        self.reachable: dict[str, set[str]] = {}
        for binding in bindings:
            self.bindings[binding.source].append(binding)
        self.symbol_imports = (
            frozenset(self.bindings) if symbol_imports is None else frozenset(symbol_imports)
        )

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
            for binding in self.bindings.get(source, ()):
                length = len(binding.local)
                reference = (binding.target, binding.member + name[length:])
                if name[:length] == binding.local and reference not in visited:
                    visited.add(reference)
                    pending.append(reference)
        return targets

    def _path_target(
        self, path: str, parts: _Name, definitions: AbstractSet[_Definition], scope: AbstractSet[str],
    ) -> _Definition | None:
        name = ".".join(parts)
        if (local := (path, name)) in definitions:
            return local
        targets = {(source, name) for source in scope} & definitions
        return next(iter(targets)) if len(targets) == 1 else None

    def target(
        self, path: str, parts: _Name, definitions: AbstractSet[_Definition], *, direct_only: bool = False,
    ) -> _Definition | None:
        """Resolve an unambiguous callable or table name in the given namespace."""
        if path in self.symbol_imports:
            targets = self._binding_targets(path, parts, definitions)
            return next(iter(targets)) if len(targets) == 1 else None
        use_direct = direct_only and not self.production[path]
        scope = self.direct.get(path, set()) if use_direct else self.from_path(path)
        return self._path_target(path, parts, definitions, scope)


class _DeclaredTables:
    """Find the declared table that owns a literal, and the calls that read a value through it."""

    def __init__(self, shapes: VariantShapes, references: _VocabularyReferences) -> None:
        self.references = references
        self.readers = shapes.readers
        self.names: set[_Definition] = {
            (owner.path, owner.name)
            for owner in shapes.owners
            if owner.table and owner.path in references.production
        }
        self.by_literal: dict[tuple[bool, str], list[Owner]] = defaultdict(list)
        self.by_path: dict[str, set[_Definition]] = defaultdict(set)
        self.visible_tables = shapes.visible_tables
        selected = _resolve_selections(shapes, references, self.names)
        for owner in shapes.owners:
            _register_table_owner(self, owner, selected)
        self.visible: dict[str, set[_Definition]] = {}

    def _path_tables(self, paths: Iterable[str]) -> set[_Definition]:
        return {table for item in paths for table in self.by_path.get(item, ())}

    def _visible_for(self, path: str) -> set[_Definition]:
        if path not in self.visible:
            references = self.references
            if references.production[path]:
                self.visible[path] = self._path_tables(references.from_path(path))
            elif path in references.symbol_imports:
                self.visible[path] = (
                    self.by_path.get(path, set()) | self.visible_tables.get(path, set())
                )
            else:
                self.visible[path] = self._path_tables({path} | references.direct.get(path, set()))
        return self.visible[path]

    def owner(self, path: str, literal: str) -> Owner | None:
        """Choose the table visible from PATH, preferring one declared in PATH itself."""
        candidates = self.by_literal.get((self.references.production[path], literal), ())
        visible = self._visible_for(path)
        return min(
            (owner for owner in candidates if (owner.path, owner.name) in visible),
            key=lambda owner: owner.path != path,
            default=None,
        )

    def read_through(self, path: str, callee: _Name, owner: Owner) -> bool:
        """Tell whether a call from PATH passes the literal to a function that reads its table."""
        reader = self.references.target(path, callee, self.readers.keys()) if callee else None
        return reader is not None and any(
            self.references.target(reader[0], name, self.names) == (owner.path, owner.name)
            for name in self.readers[reader]
        )


def _resolve_selections(
    shapes: VariantShapes, references: _VocabularyReferences, names: AbstractSet[_Definition],
) -> set[_Definition]:
    selected = {target for _, target in shapes.resolved_selections if target in names}
    for sel_path, sel_name in shapes.selections:
        if (found := references.target(sel_path, sel_name, names, direct_only=True)) is not None:
            selected.add(found)
    return selected


def _register_table_owner(
    tables: _DeclaredTables, owner: Owner, selected: AbstractSet[_Definition],
) -> None:
    key = (owner.path, owner.name)
    if not owner.table or key not in selected:
        return
    tables.by_path[owner.path].add(key)
    sourced = tables.references.production[owner.path]
    for literal in owner.literals:
        tables.by_literal[sourced, literal].append(owner)


def _place(path: str, line: int, name: str) -> dict[str, str | int]:
    return {ResultField.PATH: path, ResultField.LINE: line, ResultField.NAME: name}


@dataclass(frozen=True)
class _DispatchTable:
    """Hold the definitions that a table's rows supply by slot, and the rows of each definition and file."""
    declared: VariantShapes.Table
    slots: Mapping[str, Mapping[_Definition, str]]
    rows: Mapping[_Definition, AbstractSet[str]]
    files: Mapping[str, AbstractSet[str]]


def _resolved_table(
    declared: VariantShapes.Table, shapes: VariantShapes, references: _VocabularyReferences,
) -> _DispatchTable:
    slots: dict[str, dict[_Definition, str]] = defaultdict(dict)
    rows: dict[_Definition, set[str]] = defaultdict(set)
    files: dict[str, set[str]] = defaultdict(set)
    for slot, key, name in declared.entries:
        target = references.target(declared.path, name, shapes.definitions.keys())
        if target is not None:
            row = shapes.label(key)
            slots[slot or declared.name].setdefault(target, row)
            rows[target].add(row)
            files[target[0]].add(row)
    files.pop(declared.path, None)
    return _DispatchTable(declared, slots, rows, files)


def _called_slots(
    shapes: VariantShapes, references: _VocabularyReferences,
) -> set[tuple[_Definition, str]]:
    names = {(table.path, table.name) for table in shapes.tables}
    return {
        (table, slot or table[1]) for path, name, slot in shapes.lookups
        if (table := references.target(path, name, names)) is not None
    }


def _dispatch_tables(shapes: VariantShapes, references: _VocabularyReferences) -> Iterator[_DispatchTable]:
    """Resolve the tables that the code looks an entry up in to call it."""
    called = _called_slots(shapes, references)
    for declared in shapes.tables:
        table = _resolved_table(declared, shapes, references)
        name = (declared.path, declared.name)
        if len(table.rows) > 1 and not called.isdisjoint((name, slot) for slot in table.slots):
            yield table


def _inside(use: VariantShapes.Reference, path: str, first: int, last: int) -> bool:
    return use.path == path and first <= use.line <= last


def _own_use(
    use: VariantShapes.Reference, variant: _Definition, span: tuple[int, int], table: _DispatchTable,
) -> bool:
    """Tell whether USE stands in the table, in VARIANT at SPAN, or in the code of its rows only."""
    declared = table.declared
    holders = (table.rows.get((use.path, use.owner)), table.files.get(use.path))
    return (
        _inside(use, declared.path, declared.start_line, declared.end_line)
        or _inside(use, variant[0], *span)
        or any(rows and rows <= table.rows[variant] for rows in holders)
    )


def _variant_steps(
    variant: _Definition, calls: Mapping[_Definition, AbstractSet[_Definition]],
) -> set[_Definition]:
    """Follow calls through the variant's file up to the first definition of another file."""
    steps: set[_Definition] = set()
    pending = [variant]
    while pending:
        step = pending.pop()
        if step not in steps:
            steps.add(step)
            if step[0] == variant[0]:
                pending.extend(calls.get(step, ()))
    return {step for step in steps if step[0] != variant[0]}


def _shared_finding(
    table: _DispatchTable, slot: str,
    shared: Iterable[_Definition], definitions: Mapping[_Definition, tuple[int, int]],
) -> Finding:
    declared, variants = table.declared, table.slots[slot]
    steps = sorted(shared, key=lambda step: (step[0], definitions[step], step[1]))
    locations = tuple(Location(variant[0], *definitions[variant]) for variant in variants)
    message = (
        f"{_SHARED_STEPS} variant-dispatch: slot {slot} variants "
        f"{' and '.join(f'{key}:{name}' for (_, name), key in variants.items())} share steps "
        f"{', '.join(name for _path, name in steps)}; move the sequence to the caller of the table. "
        f"Table: {declared.path}:{declared.start_line} {declared.name}."
    )
    return Finding(
        message, len(steps), f"{locations[0].path}:{locations[0].start_line}",
        {
            static_findings.DIAGNOSTIC_CODE_FIELD: _SHARED_STEPS,
            "table": _place(declared.path, declared.start_line, declared.name),
            "slot": slot,
            "variants": [
                _place(path, definitions[path, name][0], name) | {"key": key}
                for (path, name), key in variants.items()
            ],
            "steps": [_place(path, definitions[path, name][0], name) for path, name in steps],
            "message": message,
        },
        locations,
        rule=f"{ADAPTER.name}/{_SHARED_STEPS}",
    )


def _outside_uses(
    uses: Iterable[tuple[VariantShapes.Reference, _Definition]], tables: list[_DispatchTable],
    definitions: Mapping[_Definition, tuple[int, int]],
) -> Iterator[Finding]:
    for use, target in uses:
        for table in tables:
            if target not in table.rows or _own_use(use, target, definitions[target], table):
                continue
            declared = table.declared
            location = Location(use.path, use.line, use.line)
            message = (
                f"{_VARIANT_USE} variant-dispatch: {location} uses variant {target[1]} "
                f"outside its table {declared.path}:{declared.start_line} {declared.name}. "
                f"Reach every variant through {declared.name}."
            )
            yield Finding(
                message, 1, str(location),
                {
                    static_findings.DIAGNOSTIC_CODE_FIELD: _VARIANT_USE,
                    "table": _place(declared.path, declared.start_line, declared.name),
                    "variant": _place(target[0], definitions[target][0], target[1]),
                    "message": message,
                },
                (location,),
                kind=_VARIANT_USE,
                rule=f"{ADAPTER.name}/{_VARIANT_USE}",
            )


def _shared_steps(
    calls: Mapping[_Definition, AbstractSet[_Definition]], tables: list[_DispatchTable],
    shapes: VariantShapes,
) -> Iterator[Finding]:
    for table in tables:
        for slot, variants in table.slots.items():
            if len(variants) < 2:
                continue
            common = set.intersection(*(_variant_steps(variant, calls) for variant in variants))
            steps = common - shapes.class_definitions
            if len(steps) >= 2:
                yield _shared_finding(table, slot, steps, shapes.definitions)


def _variant_findings(shapes: VariantShapes, references: _VocabularyReferences) -> list[Finding]:
    """Report the uses that bypass a dispatch table and the steps that its variants share."""
    tables = list(_dispatch_tables(shapes, references))
    if not tables:
        return []
    uses = [
        (use, target) for use in shapes.references
        if (target := references.target(use.path, use.name, shapes.definitions.keys())) is not None
    ]
    calls: dict[_Definition, set[_Definition]] = defaultdict(set)
    for use, target in uses:
        if use.called:
            calls[use.path, use.owner].add(target)
    return [
        *_outside_uses(uses, tables, shapes.definitions), *_shared_steps(calls, tables, shapes),
    ]


def _literal_candidates(shapes: VariantShapes, references: _VocabularyReferences) -> list[Finding]:
    tables = _DeclaredTables(shapes, references)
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
    by_symbol_imports: dict[bool, set[str]] = {False: set(), True: set()}

    def read(
        _language: str, reader: tuple[VariantDriver, languages.Language], paths: list[str],
    ) -> Iterable[tuple[str, bool]]:
        driver, record = reader
        shapes.read(context, paths, driver, record)
        by_symbol_imports[record.symbol_imports].update(paths)
        return dict.fromkeys(paths, record.sourced_tables).items()

    production: _Production = dict(run_readers(
        partition_languages(context.registered_languages(selected)), language_for, read,
        missing=refuse_language,
    ))
    shapes.owners.sort(key=lambda owner: (owner.path, owner.start_line, owner.name))
    candidates = _candidate_findings(shapes)
    if (shapes.uses and (shapes.selections or shapes.resolved_selections)) or shapes.lookups:
        edges, bindings = edges_for(context)
        references = _VocabularyReferences(
            edges, bindings, production, symbol_imports=by_symbol_imports[True],
        )
        candidates.extend(_literal_candidates(shapes, references))
        candidates.extend(_variant_findings(shapes, references))
    return candidates, len(shapes.owners)


def _finish(
    run: CheckRun,
    measured: tuple[list[Finding], int],
) -> CheckResult:
    candidates, count = measured
    findings = []
    occurrences: dict[str, Finding] = {}
    for finding in candidates:
        if finding.kind in {_VOCABULARY_LITERAL, _VARIANT_USE}:
            previous = occurrences.get(finding.subject)
            occurrences[finding.subject] = (
                finding if previous is None else replace(previous, value=previous.value + 1)
            )
        else:
            findings.append(finding)
    findings.extend(occurrences.values())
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
    rules=CatalogRule.catalog(
        ("python", "lisp", "bash"), "VSD", "TRIAL", _VOCABULARY_LITERAL, _VARIANT_USE, _SHARED_STEPS,
        unit=CatalogRule.OCCURRENCES,
    ),
)
