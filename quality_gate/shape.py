"""Function-shape checks: CRAP-payoff fragmentation, pass-through wrappers,
single-caller chains and repeated function bodies.

One parse of the selected production files feeds four structural rules, and the
judged commit range feeds the refactor total-complexity rule.  A finding is a
violation of a rule's predicate, reported as value 1 against threshold 0, so any
finding fails the check: there is no baseline key and no suppression.  A missing
or invalid input is a configuration error, never a skipped rule.
"""
from __future__ import annotations

import itertools
import re
import sys
from collections import defaultdict, deque
from collections.abc import (
    Callable, Container, Hashable, Iterable, Iterator, Mapping, Sequence, Set as AbstractSet,
)
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Final

from .fails_first import REFACTOR_PREFIX
from .guidance import AdapterGuidance
from . import comments, crap, embedded_programs
from .adapter_core import (
    AdapterContext, AdapterDescriptor, CatalogRule, LanguageRegistry, ProfileRule,
    declared_reader, optional_driver,
)
from .files import (
    GitInspectionError,
    DiffBase,
    InventoryClasses,
    MeasurementUnavailableError,
    Repository,
    Source,
    partition_languages,
    select_files,
)
from .gate_result import CheckOutcome, CheckResult, CheckRun, Measurement, MeasurementValue, ResultField
from .json_input import JsonObject
from .languages import (
    CallSite,
    FileIndex,
    FunctionShape,
    Languages,
    ShapeDriver,
    ShapeSources,
)
from .policy import (
    Config, ConfigError, GateError, Layer, ParsedSpec, PolicyTable, RULE_FIELD, RawTable,
)
from .consumers import measure_consumers
from .thresholds import Finding, Location
from .runner import CheckDeadline, Scratch

METRIC_VERSION = "python-shape/1"
DEFAULT_BASE = "HEAD"
DEFAULT_MAX_CHAIN = 6
DEFAULT_CLONE_MIN_TOKENS = 30
DEFAULT_CLONE_SIMILARITY = 0.95
CALL_SITES_FIELD: Final = "call_sites"
DIRECT_TEST_FIELD: Final = "direct_test"
CALLER_FIELD: Final = "caller"
CALLER_CC_FIELD: Final = "caller_cc"
HELPER_FIELD: Final = "helper"
HELPER_CC_FIELD: Final = "helper_cc"
HELPER_FILE_FIELD: Final = "helper_file"
HELPER_NAME_FIELD: Final = "helper_name"
CC_BEFORE_FIELD: Final = "cc_before"
CC_AFTER_FIELD: Final = "cc_after"
FIRST_FIELD: Final = "first"
SECOND_FIELD: Final = "second"
SIMILARITY_FIELD: Final = "similarity"
MIN_TOKENS_FIELD: Final = "min_tokens"
CALLEE_FIELD: Final = "callee"
FORWARDED_FIELD: Final = "forwarded"
CONSTANTS_FIELD: Final = "constants"
CHAIN_DEPTH_FIELD: Final = "chain_depth"
CHAIN_FIELD: Final = "chain"
LONGEST_FIELD: Final = "longest"
RATIO_FIELD: Final = "ratio"
TOKENS_FIELD: Final = "tokens"


@dataclass(frozen=True)
class _ShapeSpec:
    max_chain: int
    clone_min_tokens: int
    clone_similarity: float
    crap_check: str | None


def _parse_spec(
    raw: RawTable, root: Path, path: Path, full_key: str
) -> ParsedSpec:
    """Validate the complexity prerequisite and structural cutoffs."""
    table = PolicyTable(raw, path, full_key)
    similarity = table.number("clone_similarity", DEFAULT_CLONE_SIMILARITY, minimum=0.5)
    if similarity > 1.0:
        raise ConfigError(
            f"{path}: {full_key}.clone_similarity: expected a finite number "
            f"in [0.5, 1.0], got {similarity:g}"
        )
    spec = _ShapeSpec(
        table.integer("max_chain", DEFAULT_MAX_CHAIN, minimum=1),
        table.integer("clone_min_tokens", DEFAULT_CLONE_MIN_TOKENS, minimum=20),
        similarity,
        table.string("crap_check") if "crap_check" in raw else None,
    )
    return ParsedSpec(spec, METRIC_VERSION, ("duplication",), threshold=0, diff_reference=DEFAULT_BASE)


@dataclass(frozen=True)
class _Diff:
    """What the diff adds: its paths, its added lines and its new files."""

    paths: frozenset[str]
    added: Mapping[str, AbstractSet[int]]
    whole: frozenset[str]


class _ShapeIndexes[Function: FunctionShape](dict[str, FileIndex[Function]]):
    """Carry function value references alongside a batch of file indexes."""

    def __init__(
        self, files: Mapping[str, FileIndex[Function]], references: tuple[CallSite, ...],
    ) -> None:
        super().__init__(files)
        self.references = references


@dataclass(frozen=True)
class _ShapeUses:
    calls: dict[str, tuple[CallSite, ...]] = field(default_factory=dict)
    tests: frozenset[str] = frozenset()
    references: dict[str, tuple[CallSite, ...]] = field(default_factory=dict)


@dataclass(frozen=True)
class _ShapeInput:
    functions: tuple[FunctionShape, ...]
    before: dict[str, dict[str, int]]
    added: tuple[FunctionShape, ...]
    uses: _ShapeUses
    spec: _ShapeSpec
    limit: float
    paths: tuple[str, ...] = ()
    unresolved_calls: tuple[CallSite, ...] = ()


def _after_path(header: str) -> str | None:
    """The after path of a diff header, or None when the diff deletes the file.

    Git appends a tab to unquoted headers for paths containing spaces.
    """
    if header == "/dev/null":
        return None
    if header.startswith('"'):
        raise GateError(
            f"shape diff: quoted path {header}; expected an unquoted path"
        )
    return header.removeprefix("b/").removesuffix("\t")


def _added_lines(header: str) -> range:
    """The added line numbers of one zero-context hunk header."""
    after = header.split("+", 1)[1].split(" ", 1)[0]
    start_text, _comma, count_text = after.partition(",")
    start = int(start_text)
    count = int(count_text) if count_text else 1
    return range(start, start + count)


def _hunks(raw: bytes) -> tuple[set[str], dict[str, set[int]]]:
    """The after paths of a zero-context diff and each one's added lines."""
    paths: set[str] = set()
    added: dict[str, set[int]] = {}
    path: str | None = None
    for line in raw.decode("utf-8", "surrogateescape").splitlines():
        if line.startswith("+++ "):
            path = _after_path(line[4:])
            if path is not None:
                paths.add(path)
                added.setdefault(path, set())
        elif path is not None and line.startswith("@@"):
            added[path].update(_added_lines(line))
    return paths, added


def _base_blob(repository: Repository, base: str, path: str) -> bytes:
    try:
        return repository.run(["show", f"{base}:{path}"], "git show").stdout
    except GitInspectionError as error:
        raise GateError(f"python-shape: base content for {path}: {error}") from error


def _live_added_lines(repository: Repository, base: str, path: str, source_bytes: bytes) -> set[int]:
    previous = _base_blob(repository, base, path)
    with Scratch.directory(prefix="qg-live-diff-") as directory:
        before, after = Path(directory) / "before", Path(directory) / "after"
        before.write_bytes(previous)
        after.write_bytes(source_bytes)
        patch = repository.run(
            ["diff", "--no-index", *Repository.PATCH, "--", str(before), str(after)],
            "shape live diff", expected=(0, 1),
        )
    return {
        number for line in patch.stdout.decode("utf-8", "surrogateescape").split("\n")
        if line.startswith("@@") for number in _added_lines(line)
    }


def _diff_lines(root: Path, base: str) -> _Diff:
    """The added line numbers of every changed path, and new whole files."""
    repository = Repository(root)
    patch = repository.run(
        [
            "diff", *Repository.PATCH, "--find-renames", "--diff-filter=ACMRTUXB",
            base, "--",
        ],
        "shape diff",
    )
    paths, added = _hunks(patch.stdout)
    new_live_paths = set()
    for path, live in repository.compare_hidden_paths(base, "shape live diff").items():
        paths.discard(path)
        added.pop(path, None)
        if live.changed and live.content is not None:
            paths.add(path)
            if live.base_mode in (None, "160000"):
                new_live_paths.add(path)
            else:
                added[path] = _live_added_lines(repository, base, path, live.content)
    untracked = frozenset(repository.untracked_files("shape untracked-file selection"))
    changed_paths = frozenset(paths) | untracked
    return _Diff(changed_paths, added, untracked | new_live_paths)


class BaseSources:
    """Git tree entries and their parsed indexes, loaded on demand."""

    def __init__(self, root: Path, base: str) -> None:
        self.repository = Repository(root)
        self.base = base
        entries = self.repository.records(["ls-tree", "-r", "-z", base, "--"], "shape base tree")
        self.paths: set[str] = set()
        self.regular_paths: set[str] = set()
        for entry in entries:
            metadata, _, path = entry.partition("\t")
            self.paths.add(path)
            if metadata.startswith("100"):
                self.regular_paths.add(path)

    def blob(self, relative: str) -> bytes:
        """Read a file from the pinned base tree without using working-tree contents."""
        return _base_blob(self.repository, self.base, relative)


def _base_inputs(sources: BaseSources, paths: set[str]) -> dict[str, dict[str, bytes]]:
    groups: dict[str, dict[str, bytes]] = {}
    for path in sorted(paths & sources.regular_paths):
        content = sources.blob(path)
        if (language := Source.of_blob(path, content).language) is not None:
            groups.setdefault(language, {})[path] = content
    return groups


def read_shapes(
    reader: ShapeDriver, request: ShapeSources, refusals: dict[str, str],
) -> Mapping[str, FileIndex[FunctionShape]]:
    """Read shapes, recording files the shape reader refuses alongside their reasons."""
    try:
        return reader(request)
    except ValueError:
        kept = dict(request.contents)
        for path, source in request.contents.items():
            try:
                reader(replace(request, contents={path: source}))
            except ValueError as refusal:
                refusals[path] = f"{path}: {refusal}"
                del kept[path]
        return reader(replace(request, contents=kept))


def _index_definitions(
    indexes: Mapping[str, FileIndex[FunctionShape]], paths: list[str],
) -> dict[str, dict[str, FunctionShape]]:
    """Index loaded callable definitions by path and stable identity for a revision comparison."""
    return {
        path: {function.identity: function for function in indexes[path].functions} if path in indexes else {}
        for path in paths
    }


def _base_complexities(
    before: dict[str, dict[str, FunctionShape]],
) -> dict[str, dict[str, int]]:
    """The before tree's definitions reduced to per-function complexity."""
    return {
        relative: {
            identity: function.cc for identity, function in functions.items()
        }
        for relative, functions in before.items()
    }


def _sites_by_name(
    sites: Iterable[CallSite], names: set[str] | None = None,
) -> dict[str, tuple[CallSite, ...]]:
    """Group callable occurrences by their unqualified names."""
    grouped: dict[str, list[CallSite]] = {}
    for site in sites:
        name = site.dispatch_name or site.name
        if names is None or name in names:
            grouped.setdefault(name, []).append(site)
    return {name: tuple(matches) for name, matches in grouped.items()}


def _uses[Function: FunctionShape](indexes: _ShapeIndexes[Function], names: set[str] | None) -> _ShapeUses:
    """Group production calls, direct-test names and function value references by name."""
    files = indexes.values()
    calls = (site for index in files if not index.is_test for site in index.calls)
    return _ShapeUses(
        _sites_by_name(calls, names),
        frozenset().union(*(index.tests for index in files)),
        _sites_by_name(indexes.references, names),
    )


def _selected_functions(
    indexes: dict[str, FileIndex[FunctionShape]], select: Callable[[FunctionShape], bool],
) -> tuple[FunctionShape, ...]:
    return tuple(
        function
        for index in indexes.values() for function in index.functions
        if select(function)
    )


def _tree_selection(
    indexes: dict[str, FileIndex[FunctionShape]], diff: _Diff,
) -> tuple[tuple[FunctionShape, ...], tuple[FunctionShape, ...]]:
    functions = _selected_functions(indexes, lambda function: True)
    added = _selected_functions(
        indexes,
        lambda function: function.path in diff.whole or bool(
            {function.start_line, function.signature_line}
            & diff.added.get(function.path, set())
        ),
    )
    return functions, added


@dataclass(frozen=True)
class _ShapeReader:
    driver: ShapeDriver
    suites: frozenset[str]
    python_import_roots: tuple[str, ...] = Config.python_import_roots

    def read(self, root: Path, sources: Mapping[str, bytes | None]) -> _ShapeIndexes[FunctionShape]:
        request = ShapeSources(
            root, sources, suites=self.suites, python_import_roots=self.python_import_roots,
        )
        files = self.driver(request) if sources else {}
        return _ShapeIndexes(files, tuple(site for index in files.values() for site in index.references))


@dataclass(frozen=True, kw_only=True)
class _ShapeCorpus:
    production: list[str]
    inputs: set[str]
    current: _ShapeIndexes[FunctionShape]
    historical: _ShapeIndexes[FunctionShape]
    diff: _Diff


def _shape_input(
    spec: _ShapeSpec,
    limit: float,
    *,
    corpus: _ShapeCorpus,
) -> _ShapeInput:
    """Build the current and historical indexes shared by the rules."""
    diff = corpus.diff
    scoped = [path for path in corpus.production if path in corpus.inputs]
    previous = corpus.historical
    indexes = corpus.current
    selected = {path: indexes[path] for path in scoped if not indexes[path].is_test}
    base_functions = _index_definitions(previous, sorted(diff.paths.intersection(scoped)))
    functions, added = _tree_selection(selected, diff)
    names = {function.final_name for function in functions}
    current = _uses(indexes, names)
    unresolved = _unresolved_sites(indexes)
    return _ShapeInput(functions, _base_complexities(base_functions), added,
                      current, spec, limit, tuple(scoped), unresolved)


def _unresolved_sites(indexes: _ShapeIndexes[FunctionShape]) -> tuple[CallSite, ...]:
    sites = itertools.chain.from_iterable(index.calls for index in indexes.values())
    return tuple(site for site in sites if site.unresolved)


_STRING_NAME = re.compile(r"[\w-]+(?:\.[\w-]+)*")


def _dotted_names(text: str) -> Iterator[str]:
    """Find whole names and contiguous parts of dotted names in a string."""
    for match in _STRING_NAME.finditer(text):
        parts = match[0].split(".")
        for start in range(len(parts)):
            for end in range(start + 1, len(parts) + 1):
                yield ".".join(parts[start:end])


def _production_indexes[Function: FunctionShape](
    indexes: Mapping[str, FileIndex[Function]],
) -> Iterator[tuple[str, FileIndex[Function]]]:
    return ((path, index) for path, index in indexes.items() if not index.is_test)


def _string_targets(
    targets: Mapping[str, FileIndex[FunctionShape]],
) -> dict[str, dict[str, str]]:
    names: dict[str, dict[str, str]] = defaultdict(dict)
    for _, index in _production_indexes(targets):
        for function in index.functions:
            qualified = (f"{module}.{function.name}" for module in index.module_names)
            for name in (function.final_name, function.name, *index.module_names, *qualified):
                names[name][function.identity] = function.final_name
    return names


def _punctuated_names(names: Iterable[str]) -> dict[str, re.Pattern[str]]:
    return {
        name: re.compile(r"(?<![\w-])" + re.escape(name) + r"(?![\w-])")
        for name in names if not _STRING_NAME.fullmatch(name)
    }


def _literal_targets(
    value: str, names: Mapping[str, dict[str, str]], punctuated: Mapping[str, re.Pattern[str]],
) -> dict[str, str]:
    spellings = names.keys() & set(_dotted_names(value))
    spellings.update(name for name, pattern in punctuated.items() if pattern.search(value))
    definitions: dict[str, str] = {}
    for spelling in spellings:
        definitions.update(names[spelling])
    return definitions


def _with_string_references(
    indexes: _ShapeIndexes[FunctionShape],
    corpus: Mapping[str, _ShapeIndexes[FunctionShape]],
) -> _ShapeIndexes[FunctionShape]:
    files = dict(itertools.chain.from_iterable(group.items() for group in corpus.values()))
    names = _string_targets(indexes)
    punctuated = _punctuated_names(names)
    references = []
    for path, index in _production_indexes(files):
        for value, line in index.strings:
            matches = _literal_targets(value, names, punctuated)
            for identity, name in sorted(matches.items()):
                references.append(CallSite.from_string(name, path, line, identity))
    return _ShapeIndexes(indexes, indexes.references + tuple(references))


def _current_paths(kinds: Mapping[str, str], readable: Container[str | None]) -> dict[str, list[str]]:
    return {
        language: paths
        for language, paths in partition_languages(kinds).items()
        if language is not None and language in readable
    }


def _current_shape_indexes(
    context: AdapterContext,
) -> Iterator[tuple[set[str], _ShapeIndexes[FunctionShape]]]:
    """Read the selected languages across the current source and test corpus."""
    selected_paths, _ = select_files(
        context.config, context.check, context.files, context.classes, context.language_drivers,
    )
    selected = set(selected_paths)
    kinds = context.registered_languages(context.inventory_files)
    if not selected.intersection(kinds):
        return
    readers = _shape_readers(context, _shape_drivers(kinds.values(), _shape_driver(context.language_drivers)))
    current = _read_current_shape(context.root, readers, _current_paths(kinds, readers))
    for _language, indexes in sorted(current.items()):
        if subjects := selected.intersection(indexes):
            yield subjects, _with_string_references(indexes, current)


def _shape_drivers(
    languages: Iterable[str], driver_for: Callable[[str], ShapeDriver],
) -> dict[str, ShapeDriver]:
    """The shape reader of each named language whose driver has one."""
    drivers = {}
    for language in sorted(set(languages)):
        driver = optional_driver(driver_for, language)
        if driver is not None:
            drivers[language] = driver
    return drivers


def _shape_readers(context: AdapterContext, drivers: Mapping[str, ShapeDriver]) -> dict[str, _ShapeReader]:
    suites = context.test_paths
    roots = context.config.python_import_roots
    return {language: _ShapeReader(driver, suites, roots) for language, driver in drivers.items()}


def _read_shape_revision(
    root: Path, readers: Mapping[str, _ShapeReader],
    sources: Mapping[str, Mapping[str, bytes | None]],
) -> dict[str, _ShapeIndexes[FunctionShape]]:
    return {language: reader.read(root, sources.get(language, {})) for language, reader in readers.items()}


def _read_current_shape(
    root: Path, readers: Mapping[str, _ShapeReader], paths: Mapping[str, list[str]],
) -> dict[str, _ShapeIndexes[FunctionShape]]:
    sources = {language: dict.fromkeys(files) for language, files in paths.items()}
    return _read_shape_revision(root, readers, sources)


def _shape_inputs(
    context: AdapterContext,
    limit: float,
    base: DiffBase,
    *,
    driver_for: Callable[[str], ShapeDriver],
) -> list[_ShapeInput]:
    spec = context.check.spec
    assert isinstance(spec, _ShapeSpec)
    diff = _diff_lines(context.root, base.commit)
    selected, _ = select_files(
        context.config, context.check, context.inventory_files, context.classes,
        context.language_drivers,
    )
    kinds = context.registered_languages(context.inventory_files)
    selected_kinds = context.registered_languages(selected)
    sources = BaseSources(context.root, base.commit)
    before_paths = selected_kinds.keys() & diff.paths
    historical = _base_inputs(sources, before_paths)
    drivers = _shape_drivers({*kinds.values(), *historical}, driver_for)
    selected_paths = _current_paths(selected_kinds, drivers)
    active = selected_paths.keys() or historical.keys() & drivers.keys()
    if not active:
        return []
    readers = _shape_readers(context, drivers)
    current = _read_current_shape(context.root, readers, _current_paths(kinds, readers))
    previous = _read_shape_revision(context.root, readers, historical)
    return [
        _shape_input(
            spec, limit,
            corpus=_ShapeCorpus(
                production=selected_paths.get(language, []),
                inputs=set(context.files),
                current=_with_string_references(current[language], current),
                historical=previous[language],
                diff=diff,
            ),
        )
        for language in sorted(active)
    ]


def _crap_limit(config: Config, spec: _ShapeSpec) -> float:
    if spec.crap_check is None:
        return crap.DEFAULT_CRAP_THRESHOLD
    expected = "expected the id of a crap check"
    check = config.checks.get(spec.crap_check)
    if check is None:
        known = ", ".join(config.checks)
        raise GateError(
            f"crap_check {spec.crap_check!r}: {expected}, got an unknown check; known checks: {known}"
        )
    descriptor = check.descriptor
    if descriptor is None or not descriptor.coverage_scored_functions or check.threshold is None:
        raise GateError(
            f"crap_check {spec.crap_check!r}: {expected}, "
            f"got {check.adapter_label} check {check.id!r}"
        )
    return check.threshold


def _single_call_site(shape: _ShapeInput, function: FunctionShape) -> CallSite | None:
    """Return the sole outside call when there are no other outside uses."""
    name = function.final_name
    references = shape.uses.references.get(name, ())
    values = (reference for reference in references if not reference.direct_callee)
    if any(_outside_sites(values, function)):
        return None
    sites = list(_outside_sites(shape.uses.calls.get(name, ()), function))
    return sites[0] if len(sites) == 1 and not sites[0].unresolved else None


def _outside(site: CallSite, function: FunctionShape) -> bool:
    if not site.reaches(function.namespace):
        return False
    if site.use_key not in (function.identity, function.final_name):
        return False
    if site.enclosing is not None:
        return function.identity not in site.enclosing
    return site.path != function.path or not function.start_line <= site.line <= function.end_line


def _cpf_call_site(shape: _ShapeInput, helper: FunctionShape) -> CallSite | None:
    """Find the single production call to a helper with no test or outside value reference."""
    if _has_direct_test(helper, shape.uses):
        return None
    return _single_call_site(shape, helper)


def _outside_sites(sites: Iterable[CallSite], function: FunctionShape) -> Iterator[CallSite]:
    """Select occurrences outside the callable's own body."""
    return (site for site in sites if _outside(site, function))


def _test_call_keys(index: FileIndex[FunctionShape]) -> Iterator[str]:
    yield from index.tests
    for site in index.calls:
        if (key := site.use_key) is not None:
            yield key


def _is_test_reference(site: CallSite, test_paths: set[str]) -> bool:
    return site.path in test_paths and site.reaches_callable


def _test_consumers[Function: FunctionShape](
    indexes: _ShapeIndexes[Function], paths: set[str],
) -> dict[str, set[str]]:
    consumers: dict[str, set[str]] = defaultdict(set)
    for path in paths:
        for key in _test_call_keys(indexes[path]):
            consumers[key].add(path)
    for site in indexes.references:
        if _is_test_reference(site, paths):
            consumers[site.definition or site.name].add(site.path)
    return consumers


def _production_uses(
    indexes: _ShapeIndexes[FunctionShape], production: dict[str, FileIndex[FunctionShape]],
) -> _ShapeUses:
    tests = indexes.keys() - production.keys()
    references = tuple(site for site in indexes.references if site.path not in tests)
    return _uses(_ShapeIndexes(production, references), None)


def _caller_sets(
    function: FunctionShape, uses: _ShapeUses,
) -> tuple[frozenset[str], ...]:
    """Return the enclosing production identities of each outside use of a definition."""
    sites = itertools.chain(
        _outside_sites(uses.calls.get(function.final_name, ()), function),
        _outside_sites(uses.references.get(function.final_name, ()), function),
    )
    return tuple(
        frozenset()
        if site.unresolved
        else frozenset(
            site.enclosing
            if site.enclosing is not None
            else ((site.caller,) if site.caller else ())
        )
        for site in sites
    )


def _live_closure(
    roots: set[str], caller_sets: Mapping[str, tuple[frozenset[str], ...]],
) -> frozenset[str]:
    """Close the live roots over production callers."""
    live = roots
    while True:
        grown = live | {
            identity for identity, sets in caller_sets.items()
            if any(owners & live for owners in sets)
        }
        if grown == live:
            return frozenset(live)
        live = grown


def _live_definitions(
    functions: list[FunctionShape], caller_sets: Mapping[str, tuple[frozenset[str], ...]],
) -> frozenset[str]:
    """Close the definitions with a use outside reported code over their production callers."""
    rootless = {
        identity for identity, sets in caller_sets.items() if not all(sets)
    }
    live = {
        function.identity for function in functions if function.protocol_method
    } | rootless
    return _live_closure(live, caller_sets)


def _reaching_test(
    identity: str, direct: Mapping[str, str], reported: frozenset[str],
    predecessors: Mapping[str, frozenset[str]],
) -> str | None:
    """Name a reaching test for a reported definition through reported callers."""
    tests = {direct[identity]} if identity in direct else set()
    frontier = [identity]
    seen = {identity}
    while frontier:
        current = frontier.pop()
        if current in direct:
            tests.add(direct[current])
        added = (predecessors.get(current, frozenset()) & reported) - seen
        seen.update(added)
        frontier.extend(added)
    return min(tests) if tests else None


def _direct_tests(
    functions: list[FunctionShape], consumers: Mapping[str, set[str]],
) -> dict[str, str]:
    """Name a consuming test for each definition a test file reaches."""
    direct: dict[str, str] = {}
    for function in functions:
        consuming = consumers.get(function.final_name, set()) | consumers.get(function.identity, set())
        if consuming:
            direct[function.identity] = min(consuming)
    return direct


def _predecessors(
    caller_sets: Mapping[str, tuple[frozenset[str], ...]],
) -> dict[str, frozenset[str]]:
    """Every production caller of each definition, across all of its uses."""
    return {
        identity: frozenset(owner for owners in sets_by_identity for owner in owners)
        for identity, sets_by_identity in caller_sets.items()
    }


def unused_definitions(context: AdapterContext) -> Iterator[tuple[FunctionShape, str | None]]:
    """Name each selected definition without live production reach and its reaching test."""
    consumed_by, _ = measure_consumers(context)
    for subjects, indexes in _current_shape_indexes(context):
        production = dict(_production_indexes(indexes))
        consumed = consumed_by(production)
        references = tuple(
            CallSite.from_string(function.final_name, path, 0, function.identity)
            for path, index in production.items() for function in index.functions
            if (function.path, function.name) in consumed
        )
        yield from _unused(subjects, _ShapeIndexes(indexes, indexes.references + references))


def _unused(
    subjects: set[str], indexes: _ShapeIndexes[FunctionShape],
) -> Iterator[tuple[FunctionShape, str | None]]:
    production = dict(_production_indexes(indexes))
    test_paths = indexes.keys() - production.keys()
    consumers = _test_consumers(indexes, test_paths)
    uses = _production_uses(indexes, production)
    functions = list(itertools.chain.from_iterable(
        production[path].functions for path in sorted(production)
    ))
    caller_sets = {function.identity: _caller_sets(function, uses) for function in functions}
    live = _live_definitions(functions, caller_sets)
    reported = frozenset(caller_sets.keys() - live)
    direct = _direct_tests(functions, consumers)
    predecessors = _predecessors(caller_sets)
    for function in functions:
        if function.path in subjects and function.identity in reported:
            yield function, _reaching_test(function.identity, direct, reported, predecessors)


def _has_direct_test(function: FunctionShape, uses: _ShapeUses) -> bool:
    return function.final_name in uses.tests or function.identity in uses.tests


def _span(function: FunctionShape) -> str:
    return f"{function.path}:{function.start_line}-{function.end_line}"


def _location(function: FunctionShape) -> Location:
    return Location(function.path, function.start_line, function.end_line)


def _number_text(value: float) -> str:
    return f"{value:g}"


def _cpf_targets(
    shape: _ShapeInput
) -> dict[str | None, tuple[int, FunctionShape]]:
    """The functions the diff lowered from above the CRAP limit to at most it."""
    targets: dict[str | None, tuple[int, FunctionShape]] = {}
    for function in shape.functions:
        before = shape.before.get(function.path, {}).get(function.identity)
        if before is not None and before > shape.limit >= function.cc:
            targets[function.identity] = (before, function)
    return targets


def _same_file_cpf_findings(
    shape: _ShapeInput, helper: FunctionShape, site: CallSite,
) -> tuple[Finding, ...]:
    """The finding for a same-file helper whose inlining keeps its caller within the limit."""
    for caller in shape.functions:
        if caller.identity == site.caller and caller.cc + helper.cc - 1 <= shape.limit:
            subject = (
                f"CPF {helper.identity} -> {caller.identity} (1 call site, no direct "
                f"test; caller CC {caller.cc}, helper CC {helper.cc}, limit "
                f"{_number_text(shape.limit)} CC; expected inline the helper, or give "
                "it a direct test because it has a meaningful independent contract; "
                "never rename it or move it to another file)"
            )
            measurement: JsonObject = {
                RULE_FIELD: "CPF",
                CALL_SITES_FIELD: 1,
                DIRECT_TEST_FIELD: False,
                "file": helper.path,
                ResultField.NAME: helper.name,
                CALLER_FIELD: caller.identity,
                HELPER_FIELD: helper.identity,
                HELPER_FILE_FIELD: helper.path,
                HELPER_NAME_FIELD: helper.name,
                CALLER_CC_FIELD: caller.cc,
                HELPER_CC_FIELD: helper.cc,
                "limit": shape.limit,
            }
            return (Finding(
                subject, 1, _span(helper), measurement,
                (_location(caller), _location(helper)), rule=f"{ADAPTER.name}/CPF",
            ),)
    return ()


def _cpf_findings(shape: _ShapeInput) -> list[Finding]:
    """Each added untested single-use helper, and each one inside a payoff target."""
    targets = _cpf_targets(shape)
    findings = []
    for helper in shape.added:
        site = _cpf_call_site(shape, helper)
        if site is None:
            continue
        target = targets.get(site.caller)
        if target is not None:
            before, function = target
            subject = (
                f"CPF {function.identity} CC {before} -> {function.cc}, helper "
                f"{helper.identity} (1 call site, no direct test; limit "
                f"{_number_text(shape.limit)} CC; expected the helper to have a direct "
                "test or a second caller, or the function to stay unsplit)"
            )
            measurement: JsonObject = {
                RULE_FIELD: "CPF",
                CALL_SITES_FIELD: 1,
                DIRECT_TEST_FIELD: False,
                "file": function.path,
                ResultField.NAME: function.name,
                CALLER_FIELD: function.identity,
                HELPER_FIELD: helper.identity,
                HELPER_FILE_FIELD: helper.path,
                HELPER_NAME_FIELD: helper.name,
                CC_BEFORE_FIELD: before,
                CC_AFTER_FIELD: function.cc,
                "limit": shape.limit,
            }
            findings.append(Finding(
                subject, 1, _span(function), measurement,
                (_location(function), _location(helper)), rule=f"{ADAPTER.name}/CPF",
            ))
            continue
        if not helper.is_method and site.path == helper.path:
            findings.extend(_same_file_cpf_findings(shape, helper, site))
            continue
        subject = (
            f"CPF {helper.identity} -> {site.caller} (1 call site, no direct "
            "test; limit 1 call site with no direct test; expected a direct "
            "test, a second caller, or the function to stay with its caller)"
        )
        measurement = {
            RULE_FIELD: "CPF",
            CALL_SITES_FIELD: 1,
            DIRECT_TEST_FIELD: False,
            "file": helper.path,
            ResultField.NAME: helper.name,
            CALLER_FIELD: site.caller,
            HELPER_FIELD: helper.identity,
            HELPER_FILE_FIELD: helper.path,
            HELPER_NAME_FIELD: helper.name,
        }
        findings.append(Finding(
            subject, 1, _span(helper), measurement,
            (_location(helper),), rule=f"{ADAPTER.name}/CPF",
        ))
    return findings


def _ptw_findings(shape: _ShapeInput) -> list[Finding]:
    """Each candidate that is a pass-through wrapper with one untested call site."""
    findings = []
    for function in shape.functions:
        wrapper = function.wrapper
        if (
            _single_call_site(shape, function) is not None
            and not _has_direct_test(function, shape.uses)
            and wrapper is not None
        ):
            subject = (
                f"PTW-SU {function.identity} -> {wrapper.callee} (forwards "
                f"{', '.join(wrapper.forwarded)}, {wrapper.constants} constants, "
                "1 call site, no direct test; limit 1 call site with no direct "
                "test; expected a direct test, a second caller, or no wrapper)"
            )
            measurement: JsonObject = {
                RULE_FIELD: "PTW-SU",
                "file": function.path,
                ResultField.NAME: function.name,
                CALLEE_FIELD: wrapper.callee,
                FORWARDED_FIELD: list(wrapper.forwarded),
                CONSTANTS_FIELD: wrapper.constants,
                CALL_SITES_FIELD: 1,
                DIRECT_TEST_FIELD: False,
            }
            findings.append(Finding(
                subject, 1, _span(function), measurement,
                (_location(function),), rule=f"{ADAPTER.name}/PTW-SU",
            ))
    return findings


def _chain_edges(
    shape: _ShapeInput, candidates: dict[str, FunctionShape]
) -> tuple[dict[str, list[str]], list[str]]:
    """The single-caller edges among the candidates, and the chain heads."""
    successors: dict[str, list[str]] = {}
    called: set[str] = set()
    for function in shape.functions:
        site = _single_call_site(shape, function)
        if site is not None and site.caller in candidates:
            successors.setdefault(site.caller, []).append(function.identity)
            called.add(function.identity)
    return successors, [item for item in candidates if item not in called]


def _chain_path(
    identity: str, successors: dict[str, list[str]], visiting: frozenset[str]
) -> tuple[int, list[str]]:
    if identity in visiting:
        return 1, [identity]
    visited = visiting | {identity}
    best = (1, [identity])
    for target in successors.get(identity, ()):
        depth, path = _chain_path(target, successors, visited)
        if depth + 1 > best[0]:
            best = (depth + 1, [identity, *path])
    return best


def _scc_findings(shape: _ShapeInput) -> list[Finding]:
    """One finding per chain of more than max_chain single-caller functions."""
    candidates = {function.identity: function for function in shape.functions}
    successors, heads = _chain_edges(shape, candidates)
    findings = []
    for head in heads:
        depth, chain = _chain_path(head, successors, frozenset())
        if depth > shape.spec.max_chain:
            limit = shape.spec.max_chain
            subject = (
                f"SCC chain depth {len(chain)}: {' -> '.join(chain)} "
                f"(limit {limit}; expected at most {limit} consecutive "
                "single-caller functions)"
            )
            measurement: JsonObject = {
                RULE_FIELD: "SCC",
                CHAIN_DEPTH_FIELD: len(chain),
                CHAIN_FIELD: list(chain),
                "limit": limit,
            }
            members = [candidates[identity] for identity in chain]
            findings.append(Finding(
                subject, 1, _span(members[0]), measurement,
                tuple(_location(member) for member in members), rule=f"{ADAPTER.name}/SCC",
            ))
    return findings


def _clone_pairs(
    functions: tuple[FunctionShape, ...],
    tokens: dict[str, tuple[str, ...]], minimum: int,
) -> list[tuple[str, str]]:
    """Each pair of functions that shares one window of minimum tokens."""
    ordered = sorted(
        functions,
        key=lambda function: (
            function.path, function.start_line, function.end_line,
            function.identity,
        ),
    )
    order = {function.identity: index for index, function in enumerate(ordered)}
    buckets: dict[tuple[str, ...], set[str]] = {}
    for function in functions:
        sequence = tokens[function.identity]
        for index in range(len(sequence) - minimum + 1):
            buckets.setdefault(
                sequence[index:index + minimum], set()
            ).add(function.identity)
    pairs: set[tuple[str, str]] = set()
    for identities in buckets.values():
        for pair in itertools.combinations(
            sorted(identities, key=order.__getitem__), 2
        ):
            pairs.add(pair)
    return sorted(pairs, key=lambda pair: (order[pair[0]], order[pair[1]]))


def _longest_common_run(
    first: tuple[str, ...], second: tuple[str, ...]
) -> int:
    previous = [0] * (len(second) + 1)
    best = 0
    for left in first:
        current = [0] * (len(second) + 1)
        for index, right in enumerate(second, 1):
            if left == right:
                current[index] = previous[index - 1] + 1
                best = max(best, current[index])
        previous = current
    return best


def _clone_finding(
    shape: _ShapeInput, first: FunctionShape, second: FunctionShape,
    tokens: dict[str, tuple[str, ...]],
) -> Finding | None:
    """The finding for two candidates whose bodies repeat a run.

    A pair is left alone when one function contains the other, when the shorter
    body is empty, when the run is below the token minimum, or when the run
    is too small a share of the shorter body.
    """
    if (
        second.name.startswith(first.name + ".")
        or first.name.startswith(second.name + ".")
    ):
        return None
    first_tokens = tokens[first.identity]
    second_tokens = tokens[second.identity]
    shorter = min(len(first_tokens), len(second_tokens))
    run = _longest_common_run(first_tokens, second_tokens)
    ratio = run / max(shorter, 1)
    if (
        run < shape.spec.clone_min_tokens
        or ratio < shape.spec.clone_similarity
    ):
        return None
    subject = (
        f"RFB {first.identity} <-> {second.identity} ({run} normalised "
        f"tokens, similarity {ratio:.2f}; limit at least "
        f"{shape.spec.clone_min_tokens} tokens at similarity "
        f"{_number_text(shape.spec.clone_similarity)}; expected no repeated "
        "function body)"
    )
    measurement: JsonObject = {
        RULE_FIELD: "RFB",
        FIRST_FIELD: first.identity,
        SECOND_FIELD: second.identity,
        LONGEST_FIELD: run,
        RATIO_FIELD: ratio,
        TOKENS_FIELD: [len(first_tokens), len(second_tokens)],
        "limit": {
            MIN_TOKENS_FIELD: shape.spec.clone_min_tokens,
            SIMILARITY_FIELD: shape.spec.clone_similarity,
        },
    }
    return Finding(
        subject, 1, _span(first), measurement,
        (_location(first), _location(second)), rule=f"{ADAPTER.name}/RFB",
    )


def _rfb_findings(shape: _ShapeInput) -> list[Finding]:
    tokens = {
        function.identity: function.tokens
        for function in shape.functions
    }
    by_identity = {
        function.identity: function for function in shape.functions
    }
    findings = []
    for first, second in _clone_pairs(
        shape.functions, tokens, shape.spec.clone_min_tokens
    ):
        finding = _clone_finding(
            shape, by_identity[first], by_identity[second], tokens
        )
        if finding is not None:
            findings.append(finding)
    return findings



_REFACTOR_RULE = "RC"


@dataclass(frozen=True)
class _CommitRecord:
    sha: str
    parent: str | None
    subject: str


@dataclass(frozen=True)
class _DiffEntry:
    path: str
    old_mode: str
    new_mode: str


@dataclass(frozen=True)
class _CodeFunction:
    path: str
    category: str
    language: str
    function: FunctionShape


@dataclass(frozen=True)
class _TreeRead:
    production: dict[str, tuple[_CodeFunction, ...] | None]
    reasons: dict[str, str]
    other: tuple[_CodeFunction, ...] = ()


@dataclass
class _RefactorState:
    production: dict[str, tuple[_CodeFunction, ...] | None] = field(default_factory=dict)
    reasons: dict[str, str] = field(default_factory=dict)

    def copy(self) -> _RefactorState:
        """Keep both maps independent from the running history state."""
        return _RefactorState(dict(self.production), dict(self.reasons))


@dataclass(frozen=True)
class _BlobPlacement:
    path: str
    blob: bytes
    category: str | None
    language: str | None
    reason: str | None


@dataclass(frozen=True)
class _RefactorUnmeasured:
    path: str
    commit: str
    trees: tuple[str, ...]
    reason: str


@dataclass(frozen=True)
class _RefactorReport:
    findings: tuple[Finding, ...] = ()
    unmeasured: tuple[_RefactorUnmeasured, ...] = ()
    rows: tuple[JsonObject, ...] = ()
    dirty: bool = False
    active: bool = False


type _RefactorEntry = tuple[JsonObject, str, _CodeFunction]


def _range_commits(root: Path, base: str) -> list[_CommitRecord]:
    """Read the commits in the judged range with their first parent and subject."""
    log = Repository(root).run(
        ["log", "-z", "--topo-order", "--format=%H%n%P%n%s", f"{base}..HEAD", "--"],
        "shape refactor commits",
    )
    if log.output_truncated:
        raise MeasurementUnavailableError("incomplete history for shape refactor commits")
    text = log.stdout_text.removesuffix("\0")
    if not text:
        return []
    commits: list[_CommitRecord] = []
    for row in text.split("\0"):
        lines = row.split("\n", 2)
        if len(lines) != 3:
            raise GateError(f"shape refactor commits: malformed commit record {row!r}")
        sha, parents, subject = lines
        parent = parents.split()[0] if parents.strip() else None
        commits.append(_CommitRecord(sha, parent, subject))
    return commits


def _tree_entries(repository: Repository, commit: str) -> list[_DiffEntry]:
    """List every tree entry of a root commit as new paths."""
    entries: list[_DiffEntry] = []
    for record in repository.records(["ls-tree", "-r", "-z", commit, "--"], "shape refactor tree"):
        metadata, _separator, path = record.partition("\t")
        fields = metadata.split()
        if not fields:
            raise GateError(f"shape refactor tree: malformed entry {record!r}")
        entries.append(_DiffEntry(path, "000000", fields[0]))
    return entries


def _raw_entry(header: str, path: str) -> _DiffEntry:
    """Read one raw diff header into its old and new modes."""
    fields = header.split()
    if len(fields) < 5:
        raise GateError(f"shape refactor diff: malformed header {header!r}")
    return _DiffEntry(path, fields[0].lstrip(":"), fields[1])


def _raw_entries(repository: Repository, parent: str, commit: str) -> list[_DiffEntry]:
    """List the raw diff entries between a parent and its commit."""
    records = repository.records(
        ["diff", "--raw", "-z", "--no-renames", parent, commit, "--"], "shape refactor diff",
    )
    if len(records) % 2:
        raise GateError("shape refactor diff: expected a path after each raw diff header")
    return [
        _raw_entry(header, path)
        for header, path in zip(records[0::2], records[1::2], strict=True)
    ]


def _diff_entries(repository: Repository, parent: str | None, commit: str) -> list[_DiffEntry]:
    """List the paths one commit changes, with their parent and commit modes."""
    if parent is None:
        return _tree_entries(repository, commit)
    return _raw_entries(repository, parent, commit)


def _tree_blob(repository: Repository, revision: str, path: str) -> bytes:
    """Read one regular file's content from a commit tree."""
    try:
        return repository.run(
            ["show", f"{revision}:{path}"], f"shape refactor content for {path}",
        ).stdout
    except GitInspectionError as error:
        raise GateError(f"shape refactor: cannot read {path} at {revision}: {error}") from error


def _blobs_at(
    repository: Repository, revision: str | None, entries: Sequence[_DiffEntry], *, old: bool,
) -> dict[str, bytes]:
    """Read the regular-file blobs of one side of the commit diff."""
    if revision is None:
        return {}
    blobs: dict[str, bytes] = {}
    for entry in entries:
        mode = entry.old_mode if old else entry.new_mode
        if mode.startswith("100"):
            blobs[entry.path] = _tree_blob(repository, revision, entry.path)
    return blobs


def _write_embedded_hosts(root: Path, hosts: Mapping[str, tuple[bytes, str]]) -> None:
    """Write the touched source blobs under a private reader root."""
    for path, (blob, _language) in sorted(hosts.items()):
        target = root / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(blob)


def _host_texts(
    context: AdapterContext, source: comments.CommentSource,
    hosts: Mapping[str, tuple[bytes, str]], language: str,
) -> list[embedded_programs.SourceText]:
    """Extract string texts from hosts written in one source language."""
    driver: comments.CommentDriver[comments.CommentSource, embedded_programs.SourceText] | None = (
        declared_reader(context.language_drivers, "embedded_programs", language)
    )
    if driver is None:
        return []
    paths = sorted(
        path for path, (_blob, item_language) in hosts.items()
        if item_language == language
    )
    found, _errors = driver(source, paths)
    return found


def _source_texts(
    context: AdapterContext, hosts: Mapping[str, tuple[bytes, str]],
) -> list[embedded_programs.SourceText]:
    """Extract string-literal program texts from the given source blobs."""
    if not hosts:
        return []
    texts: list[embedded_programs.SourceText] = []
    with Scratch.directory(prefix="qg-shape-embedded-") as directory:
        root = Path(directory)
        _write_embedded_hosts(root, hosts)
        source = comments.CommentSource(root, CheckDeadline.remaining, 30)
        languages = sorted({language for _blob, language in hosts.values()})
        for language in languages:
            texts.extend(_host_texts(context, source, hosts, language))
    return texts


def _validate_counts(language: str, counts: list[int], expected: int) -> list[int]:
    """Refuse a program parser report that does not match the texts."""
    if len(counts) != expected:
        raise ValueError(f"{language}: program parser returned {len(counts)} counts for {expected} texts")
    if any(type(count) is not int or count < 0 for count in counts):
        raise ValueError(f"{language}: program parser returned a count outside non-negative integers")
    return counts


def _language_counts(
    context: AdapterContext, source: comments.CommentSource,
    language: str, texts: Sequence[embedded_programs.SourceText],
) -> list[int] | None:
    """Ask one program parser for its definition count on each text."""
    driver: Callable[[comments.CommentSource, list[str]], list[int]] | None = (
        declared_reader(context.language_drivers, "program_definitions", language)
    )
    if driver is None:
        return None
    counts = driver(source, [text.text for text in texts])
    return _validate_counts(language, counts, len(texts))


def _program_counts(
    context: AdapterContext, texts: Sequence[embedded_programs.SourceText],
) -> list[tuple[str, list[int]]]:
    """Collect every program parser's definition counts for the texts."""
    source = comments.CommentSource(context.root, CheckDeadline.remaining, 30)
    ranked: list[tuple[str, list[int]]] = []
    for language in sorted(context.language_drivers):
        counts = _language_counts(context, source, language, texts)
        if counts is not None:
            ranked.append((language, counts))
    return ranked


def _accepted_language(index: int, ranked: Sequence[tuple[str, list[int]]]) -> str | None:
    """Name the parser with the most definitions for one text, if any."""
    positive = [
        (counts[index], language)
        for language, counts in ranked if counts[index] > 0
    ]
    if not positive:
        return None
    return max(positive, key=lambda item: item[0])[1]


def _program_languages(
    context: AdapterContext, texts: Sequence[embedded_programs.SourceText],
) -> list[tuple[str, embedded_programs.SourceText]]:
    """Name the programming language each string text parses as, if any."""
    if not texts:
        return []
    ranked = _program_counts(context, texts)
    selected: list[tuple[str, embedded_programs.SourceText]] = []
    for index, text in enumerate(texts):
        language = _accepted_language(index, ranked)
        if language is not None:
            selected.append((language, text))
    return selected


def _embedded_sources(
    selected: Sequence[tuple[str, embedded_programs.SourceText]],
    readers: Mapping[str, _ShapeReader],
) -> tuple[dict[str, dict[str, bytes]], dict[str, str]]:
    """Group embedded program texts into virtual source files by language."""
    grouped: dict[str, dict[str, bytes]] = defaultdict(dict)
    origins: dict[str, str] = {}
    for index, (language, text) in enumerate(selected):
        if language not in readers:
            continue
        virtual = f"{text.path}.__embedded_{text.line}_{index}"
        grouped[language][virtual] = text.text.encode("utf-8", "replace")
        origins[virtual] = text.path
    return grouped, origins


def _embedded_group(
    context: AdapterContext, language: str, contents: Mapping[str, bytes],
    origins: Mapping[str, str], reader: _ShapeReader,
) -> list[_CodeFunction]:
    """Measure the functions of one language's embedded program texts."""
    request = ShapeSources(
        context.root, dict(contents), suites=frozenset(),
        python_import_roots=context.config.python_import_roots,
    )
    refusals: dict[str, str] = {}
    indexes = read_shapes(reader.driver, request, refusals)
    functions: list[_CodeFunction] = []
    for virtual, index in indexes.items():
        host = origins[virtual]
        functions.extend(
            _CodeFunction(host, "embedded", language, function)
            for function in index.functions
        )
    return functions


def _embedded_functions(
    context: AdapterContext,
    hosts: Mapping[str, tuple[bytes, str]],
    readers: Mapping[str, _ShapeReader],
) -> tuple[_CodeFunction, ...]:
    """Measure functions inside the readable embedded programs of the touched files."""
    selected = _program_languages(context, _source_texts(context, hosts))
    grouped, origins = _embedded_sources(selected, readers)
    functions: list[_CodeFunction] = []
    for language, contents in sorted(grouped.items()):
        functions.extend(
            _embedded_group(context, language, contents, origins, readers[language]),
        )
    return tuple(functions)


def _blob_kind(context: AdapterContext, path: str, blob: bytes) -> tuple[str | None, str | None]:
    """Classify one blob as production, test or non-code and return its language."""
    source = Source.of_blob(path, blob)
    kind = source.file_class(path, discovery=context.config.discovery)
    if kind is None or not InventoryClasses.is_code(kind):
        return None, None
    category = "test" if InventoryClasses.is_test(kind) else "production"
    return category, source.language


def _missing_measurement(category: str, language: str | None) -> str | None:
    """Explain why a production blob's language has no complexity measurement."""
    if category != "production":
        return None
    if language is None:
        return "unknown language: shape facts not measured"
    return f"{language}: shape facts not measured"


def _classify_blob(
    context: AdapterContext, path: str, blob: bytes, readers: Mapping[str, _ShapeReader],
) -> _BlobPlacement:
    """Place one blob by class and measurement availability."""
    category, language = _blob_kind(context, path, blob)
    if category is None:
        return _BlobPlacement(path, blob, None, None, None)
    if language is not None and language in readers:
        return _BlobPlacement(path, blob, category, language, None)
    reason = _missing_measurement(category, language)
    return _BlobPlacement(path, blob, category, None, reason)


def _classify_blobs(
    context: AdapterContext, blobs: Mapping[str, bytes], readers: Mapping[str, _ShapeReader],
) -> list[_BlobPlacement]:
    """Classify each supplied blob of one tree revision."""
    return [
        _classify_blob(context, path, blob, readers)
        for path, blob in sorted(blobs.items())
    ]


def _read_group(
    context: AdapterContext, language: str, contents: Mapping[str, bytes],
    reader: _ShapeReader, category: str,
) -> tuple[dict[str, tuple[_CodeFunction, ...] | None], dict[str, str]]:
    """Read one language category's blobs and record refused files apart."""
    request = ShapeSources(
        context.root, dict(contents), suites=frozenset(contents) if category == "test" else frozenset(),
        python_import_roots=context.config.python_import_roots,
    )
    refusals: dict[str, str] = {}
    indexes = read_shapes(reader.driver, request, refusals)
    values: dict[str, tuple[_CodeFunction, ...] | None] = {}
    reasons: dict[str, str] = {}
    for path in sorted(contents):
        if path in refusals:
            values[path] = None
            reasons[path] = refusals[path].removeprefix(f"{path}: ")
            continue
        index = indexes.get(path)
        if index is None:
            values[path] = None
            reasons[path] = f"{path}: shape facts not measured"
            continue
        values[path] = tuple(
            _CodeFunction(path, category, language, function)
            for function in index.functions
        )
    return values, reasons


def _production_functions(
    context: AdapterContext, placements: Sequence[_BlobPlacement],
    readers: Mapping[str, _ShapeReader],
) -> tuple[dict[str, tuple[_CodeFunction, ...] | None], dict[str, str]]:
    """Read production functions for every production placement."""
    production: dict[str, tuple[_CodeFunction, ...] | None] = {}
    reasons: dict[str, str] = {}
    groups: dict[str, dict[str, bytes]] = defaultdict(dict)
    for item in placements:
        if item.category != "production":
            continue
        if item.language is None:
            production[item.path] = None
            reasons[item.path] = item.reason or "shape facts not measured"
        else:
            groups[item.language][item.path] = item.blob
    for language, contents in sorted(groups.items()):
        values, group_reasons = _read_group(
            context, language, contents, readers[language], "production",
        )
        production.update(values)
        reasons.update(group_reasons)
    return production, reasons


def _host_files(
    placements: Sequence[_BlobPlacement], readers: Mapping[str, _ShapeReader],
) -> dict[str, tuple[bytes, str]]:
    """Select readable production blobs for embedded string extraction."""
    hosts: dict[str, tuple[bytes, str]] = {}
    for item in placements:
        language = item.language
        if item.category != "production" or language is None or language not in readers:
            continue
        hosts[item.path] = (item.blob, language)
    return hosts


def _test_files(
    placements: Sequence[_BlobPlacement], readers: Mapping[str, _ShapeReader],
) -> dict[str, dict[str, bytes]]:
    """Group readable test blobs by language."""
    groups: dict[str, dict[str, bytes]] = defaultdict(dict)
    for item in placements:
        language = item.language
        if item.category != "test" or language is None or language not in readers:
            continue
        groups[language][item.path] = item.blob
    return groups


def _functions_of(
    values: Mapping[str, tuple[_CodeFunction, ...] | None],
) -> list[_CodeFunction]:
    """Keep the measured functions from a group read."""
    return [
        item for functions in values.values() if functions is not None for item in functions
    ]


def _test_functions(
    context: AdapterContext, placements: Sequence[_BlobPlacement],
    readers: Mapping[str, _ShapeReader],
) -> list[_CodeFunction]:
    """Read test functions for the embedded-placement pass."""
    functions: list[_CodeFunction] = []
    for language, contents in sorted(_test_files(placements, readers).items()):
        values, _reasons = _read_group(
            context, language, contents, readers[language], "test",
        )
        functions.extend(_functions_of(values))
    return functions


def _other_functions(
    context: AdapterContext, placements: Sequence[_BlobPlacement],
    readers: Mapping[str, _ShapeReader],
) -> tuple[_CodeFunction, ...]:
    """Read test functions and embedded programs in the touched files."""
    other = _test_functions(context, placements, readers)
    hosts = _host_files(placements, readers)
    if hosts:
        other.extend(_embedded_functions(context, hosts, readers))
    return tuple(other)


def _read_tree(
    context: AdapterContext,
    blobs: Mapping[str, bytes],
    readers: Mapping[str, _ShapeReader],
    *,
    all_categories: bool,
) -> _TreeRead:
    """Classify and measure every supplied blob of one commit tree."""
    placements = _classify_blobs(context, blobs, readers)
    production, reasons = _production_functions(context, placements, readers)
    other = _other_functions(context, placements, readers) if all_categories else ()
    return _TreeRead(production, reasons, other)


def _head_state(shapes: Sequence[_ShapeInput]) -> _RefactorState:
    """Reduce the current production shapes to their HEAD function map."""
    grouped: dict[str, list[_CodeFunction]] = defaultdict(list)
    for shape in shapes:
        for function in shape.functions:
            grouped[function.path].append(
                _CodeFunction(function.path, "production", "", function),
            )
    return _RefactorState({path: tuple(items) for path, items in grouped.items()})


def _state_total(state: _RefactorState) -> int:
    """Sum complexity of the measured production functions of one tree."""
    return sum(
        item.function.cc for value in state.production.values()
        if value is not None for item in value
    )


def _apply_tree(state: _RefactorState, paths: Iterable[str], tree: _TreeRead) -> None:
    """Replace the touched paths of the running state with one tree's results."""
    for path in paths:
        if path in tree.production:
            value = tree.production[path]
            if value is None:
                state.production[path] = None
                state.reasons[path] = tree.reasons.get(path, f"{path}: shape facts not measured")
            else:
                state.production[path] = value
                state.reasons.pop(path, None)
        else:
            state.production.pop(path, None)
            state.reasons.pop(path, None)


def _tree_items(read: _TreeRead) -> list[_CodeFunction]:
    """Collect production, test and embedded functions of one touched tree."""
    items = [
        item for functions in read.production.values() if functions is not None
        for item in functions
    ]
    items.extend(read.other)
    return items


def _match_functions(
    parent: Sequence[_CodeFunction],
    commit: Sequence[_CodeFunction],
    key: Callable[[_CodeFunction], Hashable],
) -> tuple[list[tuple[_CodeFunction, _CodeFunction]], list[_CodeFunction], list[_CodeFunction]]:
    """Pair parent and commit functions by key, keeping unmatched sides."""
    buckets: dict[Hashable, deque[_CodeFunction]] = {}
    ordered_parent = sorted(
        parent, key=lambda item: (item.path, item.function.identity, item.category),
    )
    ordered_commit = sorted(
        commit, key=lambda item: (item.path, item.function.identity, item.category),
    )
    for item in ordered_parent:
        buckets.setdefault(key(item), deque()).append(item)
    pairs: list[tuple[_CodeFunction, _CodeFunction]] = []
    remaining: list[_CodeFunction] = []
    for item in ordered_commit:
        bucket = buckets.get(key(item))
        if bucket:
            pairs.append((bucket.popleft(), item))
        else:
            remaining.append(item)
    leftover = sorted(
        (item for bucket in buckets.values() for item in bucket),
        key=lambda item: (item.path, item.function.identity, item.category),
    )
    return pairs, leftover, remaining


def _pair_code_functions(
    parent: Sequence[_CodeFunction], commit: Sequence[_CodeFunction],
) -> tuple[list[tuple[_CodeFunction, _CodeFunction]], list[_CodeFunction]]:
    """Pair moved and modified functions by identity, definition and name."""
    pairs, parent_left, commit_left = _match_functions(
        parent, commit, lambda item: item.function.identity,
    )
    exact, parent_left, commit_left = _match_functions(
        parent_left, commit_left, lambda item: (item.language, item.function.definition),
    )
    named, _parent_left, commit_left = _match_functions(
        parent_left, commit_left, lambda item: (item.language, item.function.final_name),
    )
    return [*pairs, *exact, *named], commit_left


def _cross_extras(before: _CodeFunction, after: _CodeFunction) -> tuple[int, int]:
    """Count the complexity a category-crossing move needs on both sides."""
    if before.category == after.category:
        return 0, 0
    if before.category == "production":
        return 0, after.function.cc
    if after.category == "production":
        return before.function.cc, 0
    return 0, 0


def _added_entry(after: _CodeFunction) -> _RefactorEntry:
    """Describe one added production function."""
    payload: JsonObject = {
        "change": "added",
        "identity": after.function.identity,
        "file": after.path,
        "name": after.function.name,
        "cc": after.function.cc,
    }
    return payload, f"added {after.function.identity} CC {after.function.cc}", after


def _rose_entry(before: _CodeFunction, after: _CodeFunction) -> _RefactorEntry | None:
    """Describe one production function whose complexity rose."""
    if after.function.cc <= before.function.cc:
        return None
    if before.category != "production" and after.category != "production":
        return None
    payload: JsonObject = {
        "change": "rose",
        "identity": after.function.identity,
        "file": after.path,
        "name": after.function.name,
        "cc_before": before.function.cc,
        "cc_after": after.function.cc,
    }
    text = f"rose {after.function.identity} CC {before.function.cc} -> {after.function.cc}"
    return payload, text, after


def _move_effects(
    pairs: Sequence[tuple[_CodeFunction, _CodeFunction]],
    commit_left: Sequence[_CodeFunction],
) -> tuple[int, int, list[_RefactorEntry]]:
    """Compute moved-code credits and the added or risen function entries."""
    parent_extra = 0
    commit_extra = 0
    entries: list[_RefactorEntry] = []
    for before, after in pairs:
        parent_credit, commit_credit = _cross_extras(before, after)
        parent_extra += parent_credit
        commit_extra += commit_credit
        rose = _rose_entry(before, after)
        if rose is not None:
            entries.append(rose)
    for after in commit_left:
        if after.category == "production":
            entries.append(_added_entry(after))
    entries.sort(key=lambda item: item[1])
    return parent_extra, commit_extra, entries


def _unmeasured_record(
    commit: _CommitRecord, path: str, parent_state: _RefactorState,
    commit_state: _RefactorState,
) -> _RefactorUnmeasured:
    """Name one production file that either tree could not measure."""
    trees: list[str] = []
    reasons: list[str] = []
    if parent_state.production.get(path) is None and path in parent_state.production:
        trees.append("parent")
        reasons.append(parent_state.reasons.get(path, f"{path}: shape facts not measured"))
    if commit_state.production.get(path) is None and path in commit_state.production:
        trees.append("commit")
        reasons.append(commit_state.reasons.get(path, f"{path}: shape facts not measured"))
    return _RefactorUnmeasured(path, commit.sha, tuple(trees), "; ".join(reasons))


def _unmeasured_records(
    commit: _CommitRecord, parent_state: _RefactorState, commit_state: _RefactorState,
) -> list[_RefactorUnmeasured]:
    """Deduplicate the unmeasured production files of one comparison."""
    paths = {
        path for state in (parent_state, commit_state)
        for path, value in state.production.items() if value is None
    }
    return [
        _unmeasured_record(commit, path, parent_state, commit_state)
        for path in sorted(paths)
    ]


def _unmeasured_row(
    commit: _CommitRecord, unmeasured: Sequence[_RefactorUnmeasured],
) -> JsonObject:
    """Report a commit whose comparison had an unmeasured production file."""
    return {
        "commit": commit.sha,
        "subject": commit.subject,
        "parent": commit.parent,
        "status": "not measured",
        "unmeasured": [
            {"path": item.path, "trees": list(item.trees), "reason": item.reason}
            for item in unmeasured
        ],
    }


def _refactor_row(
    commit: _CommitRecord, before: int, after: int, entries: Sequence[_RefactorEntry],
) -> JsonObject:
    """Report one judged refactor commit's totals and changed functions."""
    return {
        "commit": commit.sha,
        "subject": commit.subject,
        "parent": commit.parent,
        "status": "fail" if after > before else "pass",
        "total_before": before,
        "total_after": after,
        "functions": [item[0] for item in entries],
    }


def _refactor_finding(
    commit: _CommitRecord, before: int, after: int, entries: Sequence[_RefactorEntry],
) -> Finding:
    """Build the finding for one refactor commit whose total complexity rose."""
    subject = _refactor_subject(
        commit, commit.parent, before, after, [item[1] for item in entries],
    )
    functions = [item[0] for item in entries]
    measurement: JsonObject = {
        RULE_FIELD: _REFACTOR_RULE,
        "commit": commit.sha,
        "parent": commit.parent,
        "subject": commit.subject,
        "total_before": before,
        "total_after": after,
        "delta": after - before,
        "limit": before,
        "functions": functions,
    }
    locations = tuple(
        Location(item.path, item.function.start_line, item.function.end_line)
        for _payload, _text, item in entries
    )
    location = str(locations[0]) if locations else commit.sha
    return Finding(
        subject, 1, location, measurement, locations,
        rule=f"{ADAPTER.name}/{_REFACTOR_RULE}",
    )


def _refactor_subject(
    commit: _CommitRecord,
    parent: str | None,
    before: int,
    after: int,
    descriptions: Sequence[str],
) -> str:
    """Describe a refactor commit's rise, totals and added or risen functions."""
    detail = "; ".join(descriptions) or "no added or risen function"
    parent_text = f" parent {parent}" if parent is not None else ""
    return (
        f"RC commit {commit.sha}{parent_text} ({commit.subject}): total complexity "
        f"{before} -> {after} exceeds parent total {before}; added or risen: {detail}; "
        "expected remove duplication, turn branches into data, or delete code, never relabel "
        "the commit as a behaviour change"
    )


def _evaluate_refactor(
    commit: _CommitRecord,
    parent_state: _RefactorState,
    commit_state: _RefactorState,
    parent_read: _TreeRead,
    commit_read: _TreeRead,
) -> tuple[Finding | None, list[_RefactorUnmeasured], JsonObject]:
    """Compare one refactor commit's totals with its parent."""
    before = _state_total(parent_state)
    after = _state_total(commit_state)
    unmeasured = _unmeasured_records(commit, parent_state, commit_state)
    if unmeasured:
        return None, unmeasured, _unmeasured_row(commit, unmeasured)
    pairs, commit_left = _pair_code_functions(_tree_items(parent_read), _tree_items(commit_read))
    parent_extra, commit_extra, entries = _move_effects(pairs, commit_left)
    before += parent_extra
    after += commit_extra
    row = _refactor_row(commit, before, after, entries)
    if after <= before:
        return None, [], row
    return _refactor_finding(commit, before, after, entries), [], row


def _missing_reader_reason(name: str | None, readers: Mapping[str, _ShapeReader]) -> str | None:
    """Explain when a production class has no complexity reader."""
    if name is None or not InventoryClasses.is_code(name) or InventoryClasses.is_test(name):
        return None
    language = name.removesuffix("-test")
    if language in readers:
        return None
    return f"{language}: shape facts not measured"


def _record_missing_readers(
    context: AdapterContext,
    readers: Mapping[str, _ShapeReader],
    state: _RefactorState,
) -> None:
    """Mark production files whose language cannot supply complexity in the baseline."""
    for path in context.files:
        if path in state.production:
            continue
        reason = _missing_reader_reason(context.classes.get(path), readers)
        if reason is not None:
            state.production[path] = None
            state.reasons[path] = reason


def _dirty_paths(repository: Repository, head: str) -> set[str]:
    """List every working-tree change against HEAD, including ignored index flags."""
    operation = "shape refactor working tree"
    return set(repository.changed_paths(head, operation)) | set(
        repository.untracked_files(operation)
    )


def _adjust_head_state(
    context: AdapterContext,
    repository: Repository,
    state: _RefactorState,
    readers: Mapping[str, _ShapeReader],
    head: str,
) -> None:
    """Replace the working tree's dirty paths in the baseline with HEAD versions."""
    dirty = _dirty_paths(repository, head)
    for path in dirty:
        state.production.pop(path, None)
        state.reasons.pop(path, None)
    sources = BaseSources(context.root, head)
    blobs = {
        path: sources.blob(path) for path in sorted(dirty) if path in sources.regular_paths
    }
    head_read = _read_tree(context, blobs, readers, all_categories=False)
    _apply_tree(state, dirty, head_read)


def _refactor_indices(commits: Sequence[_CommitRecord]) -> list[int]:
    """Locate every commit whose subject carries the refactor prefix."""
    return [
        index for index, commit in enumerate(commits)
        if commit.subject.startswith(REFACTOR_PREFIX)
    ]


def _refactor_step(
    context: AdapterContext, repository: Repository, commit: _CommitRecord,
    state: _RefactorState, readers: Mapping[str, _ShapeReader],
) -> tuple[Finding | None, list[_RefactorUnmeasured], JsonObject]:
    """Judge one refactor commit and move the running state to its parent."""
    entries = _diff_entries(repository, commit.parent, commit.sha)
    paths = [entry.path for entry in entries]
    old_blobs = _blobs_at(repository, commit.parent, entries, old=True)
    new_blobs = _blobs_at(repository, commit.sha, entries, old=False)
    commit_read = _read_tree(context, new_blobs, readers, all_categories=True)
    commit_state = state.copy()
    _apply_tree(commit_state, paths, commit_read)
    parent_read = _read_tree(context, old_blobs, readers, all_categories=True)
    _apply_tree(state, paths, parent_read)
    return _evaluate_refactor(commit, state, commit_state, parent_read, commit_read)


def _other_step(
    context: AdapterContext, repository: Repository, commit: _CommitRecord,
    state: _RefactorState, readers: Mapping[str, _ShapeReader],
) -> None:
    """Move the running state across a commit with another subject."""
    entries = _diff_entries(repository, commit.parent, commit.sha)
    paths = [entry.path for entry in entries]
    old_blobs = _blobs_at(repository, commit.parent, entries, old=True)
    parent_read = _read_tree(context, old_blobs, readers, all_categories=False)
    _apply_tree(state, paths, parent_read)


def _judge_commits(
    context: AdapterContext,
    repository: Repository,
    commits: Sequence[_CommitRecord],
    state: _RefactorState,
    readers: Mapping[str, _ShapeReader],
) -> tuple[list[Finding], list[_RefactorUnmeasured], list[JsonObject]]:
    """Judge each refactor commit in order and move the state through the range."""
    findings: list[Finding] = []
    unmeasured: list[_RefactorUnmeasured] = []
    rows: list[JsonObject] = []
    for commit in commits:
        if commit.subject.startswith(REFACTOR_PREFIX):
            finding, commit_unmeasured, row = _refactor_step(
                context, repository, commit, state, readers,
            )
            rows.append(row)
            unmeasured.extend(commit_unmeasured)
            if finding is not None:
                findings.append(finding)
        else:
            _other_step(context, repository, commit, state, readers)
    return findings, unmeasured, rows


def _run_refactor(
    context: AdapterContext,
    base: DiffBase,
    shapes: Sequence[_ShapeInput],
    driver_for: Callable[[str], ShapeDriver],
) -> _RefactorReport:
    """Judge each refactor commit of the range against its own parent."""
    repository = Repository(context.root)
    committed = _range_commits(context.root, base.commit)
    head = committed[0].sha if committed else base.commit
    dirty = bool(_dirty_paths(repository, head))
    refactor_indices = _refactor_indices(committed)
    if not refactor_indices:
        return _RefactorReport(dirty=dirty, active=dirty)
    drivers = _shape_drivers(context.language_drivers, driver_for)
    readers = _shape_readers(context, drivers)
    state = _head_state(shapes)
    _record_missing_readers(context, readers, state)
    if dirty:
        _adjust_head_state(context, repository, state, readers, head)
    findings, unmeasured, rows = _judge_commits(
        context, repository, committed[:refactor_indices[-1] + 1], state, readers,
    )
    return _RefactorReport(
        findings=tuple(findings), unmeasured=tuple(unmeasured), rows=tuple(rows),
        dirty=dirty, active=True,
    )


RULES: tuple[Callable[[_ShapeInput], list[Finding]], ...] = (
    _cpf_findings, _ptw_findings, _scc_findings, _rfb_findings,
)


def _findings(shape: _ShapeInput) -> list[Finding]:
    """One finding per violation of any rule, in subject order."""
    findings = [
        finding
        for rule in RULES
        for finding in rule(shape)
    ]
    findings.sort(key=lambda item: item.subject)
    return findings


def _run_shape(context: AdapterContext) -> CheckResult:
    """Measure selected definitions and evaluate function structure against the judged base and callers."""
    run = CheckRun(context.check, context.prefix)
    spec = context.check.spec
    assert isinstance(spec, _ShapeSpec)
    try:
        limit = _crap_limit(context.config, spec)
        base = context.base_override.for_scope(context.root, DEFAULT_BASE)
        CheckDeadline.mark("shape analysis")
        driver_for = _shape_driver(context.language_drivers)
        shapes = _shape_inputs(
                     context,
                     limit,
                     base,
                     driver_for=driver_for)
        refactor = _run_refactor(context, base, shapes, driver_for)
    except (GateError, MeasurementUnavailableError, OSError, ValueError) as error:
        return run.misconfigured(error)
    return _finish_shape(run, shapes, base, refactor)


def _print_refactor_messages(prefix: str, report: _RefactorReport) -> None:
    """Report the dirty-tree note and each unmeasured production file."""
    if report.dirty:
        print(
            f"{prefix}: working tree changes have no commit subject and are not judged "
            f"by {_REFACTOR_RULE}",
            file=sys.stderr,
        )
    for item in report.unmeasured:
        print(
            f"{prefix}: {item.path}: not measured ({item.reason}; commit {item.commit})",
            file=sys.stderr,
        )


def _with_unmeasured(result: CheckResult, report: _RefactorReport) -> CheckResult:
    """Withhold a pass when a refactor commit had an unmeasured production file."""
    if not report.unmeasured or result.outcome != CheckOutcome.PASS:
        return result
    result.outcome = "unsupported"
    result.execution = "not_run"
    result.satisfied = False
    result.reason = "; ".join(
        f"{item.path}: not measured ({item.reason})" for item in report.unmeasured
    )
    return result


def _unmeasured_fields(report: _RefactorReport) -> list[Measurement]:
    """Serialize the unmeasured production files of the judged range."""
    return [
        {
            "path": item.path,
            "commit": item.commit,
            "trees": list(item.trees),
            "reason": item.reason,
        }
        for item in report.unmeasured
    ]


def _working_tree_field() -> Measurement:
    """State that the dirty working tree has no subject and is not judged."""
    return {
        "judged": False,
        "reason": "working tree changes have no commit subject",
    }


def _refactor_fields(report: _RefactorReport | None) -> Measurement:
    """Expose the refactor range rows, unmeasured files and dirty-tree note."""
    fields: dict[str, MeasurementValue] = {}
    if report is None:
        return fields
    if report.active:
        fields["refactor_commits"] = list(report.rows)
        if report.unmeasured:
            fields["refactor_unmeasured"] = _unmeasured_fields(report)
    if report.dirty:
        fields["working_tree"] = _working_tree_field()
    return fields


def _finish_shape(
    run: CheckRun, shapes: list[_ShapeInput], base: DiffBase,
    refactor: _RefactorReport | None = None,
) -> CheckResult:
    CheckDeadline.mark("shape rules")
    report = refactor or _RefactorReport()
    functions = set(itertools.chain.from_iterable(shape.functions for shape in shapes))
    findings = sorted(
        [*(finding for shape in shapes for finding in _findings(shape)), *report.findings],
        key=lambda item: item.subject,
    )
    measurement = _shape_measurement(shapes, base, len(functions), run.prefix, report)
    summary = f"{len(functions)} functions measured"
    _print_refactor_messages(run.prefix, report)
    result = run.judge(findings, summary, measurement)
    return _with_unmeasured(result, report)


def _shape_measurement(
    shapes: list[_ShapeInput], base: DiffBase, count: int, prefix: str,
    report: _RefactorReport | None = None,
) -> Measurement:
    measurement: Measurement = {
        "functions": count,
        ResultField.ADDED: sum(len(shape.added) for shape in shapes),
        "base": base.measurement(),
        **_refactor_fields(report),
    }
    sites = itertools.chain.from_iterable(shape.unresolved_calls for shape in shapes)
    unresolved: list[Measurement] = [
        {"file": site.path, "line": site.line, "target": site.target} for site in sites
    ]
    if unresolved:
        print(f"{prefix}: {len(unresolved)} unresolved calls", flush=True)
        return {**measurement, "unresolved_calls": unresolved}
    return measurement


def _shape_driver(registry: LanguageRegistry) -> Callable[[str | None], ShapeDriver]:
    """Bind shape measurement to the supplied language records."""
    return Languages(registry).reader("shape_facts")


_SHAPE_REASON = "not derived: no recorded origin; derivation is queue row GTD"


ADAPTER = AdapterDescriptor(
    "shape",
    ("max_chain", "clone_min_tokens", "clone_similarity", "crap_check"),
    _parse_spec,
    _run_shape,
    location_coverage="complete",
    runs_suite=False,
    judges_tests=False,
    judges_non_code=False,
    measures="tree",
    profile_rule=ProfileRule(
        0, "shape_facts", required=True, coverage_priority=16,
        limits=(("max_chain", 6), ("clone_min_tokens", 30), ("clone_similarity", 0.95)),
        limit_reasons={
            "max_chain": _SHAPE_REASON,
            "clone_min_tokens": _SHAPE_REASON,
            "clone_similarity": _SHAPE_REASON,
        },
    ),
    layer=Layer.SHAPE,
    guidance=AdapterGuidance(
        principle=(
            "Improve the shape of a change by removing duplication and giving each abstraction a real "
            "purpose."
        ),
        fixes=(
            "Delete redundant forwarding functions.",
            "Replace cloned behavior with one cohesive implementation.",
            "Shorten single-caller chains and keep a helper only when it owns a clear responsibility.",
            "Remove duplication, turn branches into data, or delete code instead of raising total "
            "complexity.",
        ),
        refused=(
            "Shattering a duplicate into smaller clones.",
            "Moving lines into untested single-use helpers to qualify on complexity.",
            "Relabelling a refactor commit as a behaviour change to let its total complexity rise.",
        ),
    ),
    rules=CatalogRule.catalog(
        ("python", "lisp", "bash"), "CPF", "PTW-SU", "SCC", "RFB", _REFACTOR_RULE,
    ),
)
