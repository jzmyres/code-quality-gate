"""Function-shape checks: pass-through wrappers, single-caller chains,
repeated function bodies, refactor decision complexity and call-graph-free
effective complexity comparison.

One parse of the selected production files feeds the structural rules, the
judged commit range feeds the refactor decision-complexity rule, and comparing
two trees tracks total production decisions D = sum(CC - 1) and excess
E = sum(max(0, CC - limit)) without asking who calls what. A missing or invalid
input is a configuration error, never a skipped rule.
"""
from __future__ import annotations

import itertools
from contextlib import contextmanager
from contextvars import ContextVar
import os
import re
from collections import Counter, defaultdict, deque
from collections.abc import (
    Callable, Container, Hashable, Iterable, Iterator, Mapping, Sequence, Set as AbstractSet,
)
from dataclasses import dataclass, field, replace
from functools import partial
from operator import attrgetter, itemgetter
from pathlib import Path, PurePosixPath
from typing import Final, Never

from .guidance import AdapterGuidance
from . import comments, crap, embedded_programs
from .adapter_core import (
    AdapterContext, AdapterDescriptor, CatalogRule, LanguageRegistry, ProfileRule,
    declared_reader, refuse_language, run_readers, skip_language,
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
from .gate_result import (
    CheckOutcome, CheckResult, CheckRun, ComplexityTotals, FunctionDebt, Measurement, MeasurementValue,
    ResultField,
)
from .json_input import JsonObject
from .languages import (
    CallSite,
    FileIndex,
    FunctionShape,
    Languages,
    ShapeDriver,
    ShapeSources,
)
from .policy import CHECK_BUDGET_SECONDS, GateError, Layer, ParsedSpec, RULE_FIELD, RawTable
from .consumers import measure_consumers
from .thresholds import Finding, Location
from .runner import CheckDeadline, Scratch

METRIC_VERSION = "python-shape/1"
REFACTOR_PREFIX = "refactor ("
DEFAULT_BASE = "HEAD"
DEFAULT_MAX_CHAIN = 6
DEFAULT_CLONE_MIN_TOKENS = 30
DEFAULT_CLONE_SIMILARITY = 0.95
CALL_SITES_FIELD: Final = "call_sites"
DIRECT_TEST_FIELD: Final = "direct_test"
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
COMPLEXITY_RULE: Final = "complexity"


@dataclass(frozen=True)
class _ShapeSpec:
    max_chain: int
    clone_min_tokens: int
    clone_similarity: float


def _parse_spec(
    _raw: RawTable, _root: Path, _path: Path, _full_key: str,
) -> ParsedSpec:
    """Give the fixed structural cutoffs."""
    spec = _ShapeSpec(
        DEFAULT_MAX_CHAIN, DEFAULT_CLONE_MIN_TOKENS, DEFAULT_CLONE_SIMILARITY,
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
    unresolved: tuple[CallSite, ...] = ()


@dataclass(frozen=True)
class _ShapeInput:
    functions: tuple[FunctionShape, ...]
    added: tuple[FunctionShape, ...]
    uses: _ShapeUses
    spec: _ShapeSpec
    paths: tuple[str, ...] = ()
    unresolved_calls: tuple[CallSite, ...] = ()
    affected: frozenset[str] | None = None
    language: str = ""
    test_paths: frozenset[str] = frozenset()

    def judges(self, identities: Iterable[str]) -> bool:
        """Select a tree predicate when any of its inputs changed in preflight."""
        return self.affected is None or not self.affected.isdisjoint(identities)

    @property
    def candidates(self) -> Iterator[FunctionShape]:
        """Select the definitions with a potentially changed single-use verdict."""
        return (item for item in self.functions if self.judges((item.identity,)))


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
    calls: list[CallSite] = []
    unresolved: list[CallSite] = []
    tests: set[str] = set()
    for index in indexes.values():
        tests.update(index.tests)
        if not index.is_test:
            calls.extend(index.calls)
        unresolved.extend(site for site in index.calls if site.unresolved)
    return _ShapeUses(
        _sites_by_name(calls, names), frozenset(tests),
        _sites_by_name(indexes.references, names), tuple(unresolved),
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
    python_import_roots: tuple[str, ...]

    def read(self, root: Path, sources: Mapping[str, bytes | None]) -> _ShapeIndexes[FunctionShape]:
        request = ShapeSources(
            root, sources, suites=self.suites, python_import_roots=self.python_import_roots,
        )
        files = self.driver(request) if sources else {}
        return _ShapeIndexes(files, tuple(site for index in files.values() for site in index.references))


@dataclass(frozen=True, kw_only=True)
class _ShapeCorpus:
    production: list[str]
    current: _ShapeIndexes[FunctionShape]
    historical: _ShapeIndexes[FunctionShape]
    diff: _Diff
    changed_only: bool = False


def _shape_input(
    spec: _ShapeSpec,
    *,
    corpus: _ShapeCorpus,
) -> _ShapeInput:
    """Build the current and historical indexes shared by the rules."""
    diff = corpus.diff
    scoped = corpus.production
    previous = corpus.historical
    indexes = corpus.current
    selected = dict(_production_indexes({path: indexes[path] for path in scoped}))
    base_functions = _index_definitions(previous, sorted(diff.paths.intersection(scoped)))
    functions, added = _tree_selection(selected, diff)
    current = _uses(indexes, None)
    affected = _affected_identities(corpus, functions, base_functions) if corpus.changed_only else None
    return _ShapeInput(functions, added, current, spec, tuple(scoped), current.unresolved, affected)


_STRING_NAME = re.compile(r"[\w-]+(?:\.[\w-]+)*")


def _dotted_names(text: str) -> Iterator[str]:
    """Find whole names and contiguous parts of dotted names in a string."""
    for match in _STRING_NAME.finditer(text):
        parts = match[0].split(".")
        for start in range(len(parts)):
            for end in range(start + 1, len(parts) + 1):
                yield ".".join(parts[start:end])


def _production_indexes[Function: FunctionShape](
    *groups: Mapping[str, FileIndex[Function]],
) -> Iterator[tuple[str, FileIndex[Function]]]:
    return ((path, index) for group in groups for path, index in group.items() if not index.is_test)


def _string_targets(
    targets: Mapping[str, FileIndex[FunctionShape]],
) -> dict[str, dict[str, str]]:
    names: dict[str, dict[str, str]] = defaultdict(dict)
    for _, index in _production_indexes(targets):
        for function in index.functions:
            qualified = (f"{module}.{function.name}" for module in index.module_names)
            for name in (function.final_name, function.name, *qualified):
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
    *,
    targets: _ShapeIndexes[FunctionShape] | None = None,
    include_words: bool = False,
) -> _ShapeIndexes[FunctionShape]:
    names = _string_targets(indexes if targets is None else targets)
    punctuated = _punctuated_names(names)
    references = []
    for path, index in _production_indexes(*corpus.values()):
        literals = dict.fromkeys(index.strings + index.literal_words) if include_words else index.strings
        for value, line in literals:
            matches = _literal_targets(value, names, punctuated)
            for identity, name in sorted(matches.items()):
                references.append(CallSite.from_string(name, path, line, identity))
    return _ShapeIndexes(indexes, indexes.references + tuple(references))


type _Evidence = tuple[str, str | None, str | None, str, bool, bool]


def _site_evidence(kind: str, sites: Iterable[CallSite]) -> Iterator[_Evidence]:
    for site in sites:
        yield kind, site.use_key, site.caller, site.namespace, site.direct_callee, site.unresolved


def _evidence(
    indexes: _ShapeIndexes[FunctionShape], paths: AbstractSet[str],
) -> Counter[_Evidence]:
    """Match uses by resolved target and caller, independently of line shifts."""
    counts: Counter[_Evidence] = Counter()
    for path in paths & indexes.keys():
        index = indexes[path]
        if index.is_test:
            counts.update(("test", key, None, "", False, False) for key in index.tests)
        else:
            counts.update(_site_evidence("call", index.calls))
    references = (site for site in indexes.references if site.path in paths)
    counts.update(_site_evidence("reference", references))
    return counts


def _changed_identities(
    functions: tuple[FunctionShape, ...],
    defined: Mapping[str, Mapping[str, FunctionShape]],
    diff: _Diff,
) -> set[str]:
    """Name the selected definitions whose source or declaration the change replaced."""
    changed: set[str] = set()
    for function in functions:
        if function.path not in diff.paths:
            continue
        previous = defined.get(function.path, {}).get(function.identity)
        previous_value = None if previous is None else (
            previous.definition, previous.cc, previous.final_name, previous.is_method,
        )
        current_value = (function.definition, function.cc, function.final_name, function.is_method)
        if function.path in diff.whole or previous_value != current_value:
            changed.add(function.identity)
    return changed


def _affected_identities(
    corpus: _ShapeCorpus, functions: tuple[FunctionShape, ...],
    defined: Mapping[str, Mapping[str, FunctionShape]],
) -> frozenset[str]:
    """Select changed definitions, their callees and targets of changed uses."""
    paths = corpus.diff.paths
    changed = _changed_identities(functions, defined, corpus.diff)
    changes = _evidence(corpus.current, paths)
    changes.subtract(_evidence(corpus.historical, paths))
    keys = {
        target for (_, target, caller, *_), delta in changes.items()
        if delta or caller in changed
    }
    return frozenset(changed.union(
        function.identity for function in functions
        if not keys.isdisjoint((function.identity, function.final_name))
    ))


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
            yield subjects, _with_string_references(indexes, current, include_words=True)


def _shape_drivers(
    languages: Iterable[str], driver_for: Callable[[str], ShapeDriver],
) -> dict[str, ShapeDriver]:
    """The shape reader of each named language whose driver has one."""
    return dict(run_readers(
        dict.fromkeys(sorted(set(languages))), driver_for,
        lambda language, driver, _group: [(language, driver)], missing=skip_language,
    ))


def _shape_readers(context: AdapterContext, drivers: Mapping[str, ShapeDriver]) -> dict[str, _ShapeReader]:
    suites = context.test_paths
    roots = context.config.python_import_roots
    return {language: _ShapeReader(driver, suites, roots) for language, driver in drivers.items()}


def _read_shape_revision(
    root: Path, readers: Mapping[str, _ShapeReader],
    sources: Mapping[str, Mapping[str, bytes | None]],
    *, suites: frozenset[str] | None = None,
) -> dict[str, _ShapeIndexes[FunctionShape]]:
    if suites is not None:
        readers = {language: replace(reader, suites=suites) for language, reader in readers.items()}
    return dict(run_readers(
        {language: sources.get(language, {}) for language in readers}, readers.__getitem__,
        lambda language, reader, contents: [(language, reader.read(root, contents))],
        missing=refuse_language,
    ))


type _CurrentShapes = dict[
    tuple[Path, tuple[tuple[str, _ShapeReader, tuple[str, ...]], ...]],
    dict[str, _ShapeIndexes[FunctionShape]],
]
_current_shapes: ContextVar[_CurrentShapes | None] = ContextVar("current_shapes", default=None)


@contextmanager
def shared_shapes() -> Iterator[None]:
    """Share the same source and test facts only within a read-only check group."""
    token = _current_shapes.set({})
    try:
        yield
    finally:
        _current_shapes.reset(token)


def _read_current_shape(
    root: Path, readers: Mapping[str, _ShapeReader], paths: Mapping[str, list[str]],
) -> dict[str, _ShapeIndexes[FunctionShape]]:
    cache = _current_shapes.get()
    sources: dict[str, dict[str, bytes | None]] = {
        language: dict.fromkeys(files) for language, files in paths.items()
    }
    if cache is None:
        return _read_shape_revision(root, readers, sources)
    key = root, tuple((name, reader, tuple(paths.get(name, ()))) for name, reader in readers.items())
    if key not in cache:
        cache[key] = _read_shape_revision(root, readers, sources)
    return cache[key]


def _historical_indexes(
    context: AdapterContext, readers: Mapping[str, _ShapeReader],
    groups: dict[str, dict[str, bytes]], current: dict[str, _ShapeIndexes[FunctionShape]],
) -> dict[str, _ShapeIndexes[FunctionShape]]:
    """Index changed blobs once, including removed tests and cross-language literals in preflight."""
    if not context.changed_only:
        return _read_shape_revision(context.root, readers, groups)
    tests = frozenset(
        path for files in groups.values() for path, blob in files.items()
        if _blob_kind(context, path, blob)[0] == "test"
    )
    previous = _read_shape_revision(context.root, readers, groups, suites=tests)
    return {
        language: _with_string_references(indexes, previous, targets=current[language])
        for language, indexes in previous.items()
    }


@dataclass(frozen=True)
class _ComplexityComparison:
    """Outcome of comparing total production decisions D and excess E."""
    before: ComplexityTotals
    after: ComplexityTotals
    credited: int
    moved: int
    worse: bool


def compare_complexity(before: ComplexityTotals, after: ComplexityTotals) -> _ComplexityComparison:
    """Reject individual debt increases and cap credit by removed decisions."""
    pairs, old, new = _match_functions(
        before.functions, after.functions, lambda item: item.identity, lambda item: item.body,
    )
    added = Counter(item.body for item in new if item.debt)
    added -= Counter(item.body for item in old)
    worse = bool(added) or any(right.debt > left.debt for left, right in pairs)
    removed = max(0, before.excess - after.excess)
    credited = min(removed, max(0, before.decisions - after.decisions))
    return _ComplexityComparison(
        before, after, credited=credited, moved=removed - credited, worse=worse,
    )


def _shape_inputs(
    context: AdapterContext,
    base: DiffBase,
    *,
    driver_for: Callable[[str], ShapeDriver],
) -> list[_ShapeInput]:
    spec = context.check.spec
    assert isinstance(spec, _ShapeSpec)
    diff = _diff_lines(context.root, base.commit)
    selected, _ = select_files(
        context.config, context.check, context.files, context.classes,
        context.language_drivers,
    )
    kinds = context.registered_languages(context.inventory_files)
    selected_kinds = context.registered_languages(selected)
    if context.changed_only:
        sources = BaseSources(context.root, base.commit)
        paths = sources.repository.live_diff_paths(base.commit, "shape preflight")
        diff = replace(diff, paths=diff.paths.union(paths))
        historical = _base_inputs(sources, set(diff.paths))
    else:
        historical = {}
    drivers = _shape_drivers({*kinds.values(), *historical}, driver_for)
    selected_paths = _current_paths(selected_kinds, drivers)
    active = selected_paths.keys() or historical.keys() & drivers.keys()
    readers = _shape_readers(context, drivers)
    current = _read_current_shape(context.root, readers, _current_paths(kinds, readers))
    previous = _historical_indexes(context, readers, historical, current)
    return [
        replace(_shape_input(
            spec,
            corpus=_ShapeCorpus(
                production=selected_paths.get(language, []),
                current=_with_string_references(current[language], current),
                historical=previous.get(language, _ShapeIndexes({}, ())),
                diff=diff,
                changed_only=context.changed_only,
            ),
        ), language=language, test_paths=context.test_paths)
        for language in sorted(active)
    ]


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


def _outside_sites(sites: Iterable[CallSite], function: FunctionShape) -> Iterator[CallSite]:
    """Select occurrences outside the callable's own body."""
    return (site for site in sites if _outside(site, function))


def _test_call_keys(index: FileIndex[FunctionShape]) -> Iterator[str]:
    yield from index.tests
    yield from (word for word, _line in index.literal_words)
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
    functions: Iterable[FunctionShape], caller_sets: Mapping[str, tuple[frozenset[str], ...]],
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
    functions: Iterable[FunctionShape], consumers: Mapping[str, set[str]],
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


def unreachable_statements(context: AdapterContext) -> Iterator[Location]:
    """Report dead suites in the same production subjects as unused definitions."""
    for subjects, indexes in _current_shape_indexes(context):
        production = dict(_production_indexes(indexes))
        for path in sorted(subjects.intersection(production)):
            yield from itertools.starmap(partial(Location, path), production[path].unreachable)


def unused_definitions(
    context: AdapterContext,
) -> Iterator[tuple[FunctionShape, str | None]]:
    """Name each selected definition without live production reach and its reaching test."""
    consumed_by, _ = measure_consumers(context)
    for subjects, indexes in _current_shape_indexes(context):
        production = dict(_production_indexes(indexes))
        consumed = consumed_by(production)
        functions = itertools.chain.from_iterable(index.functions for index in production.values())
        references = tuple(
            CallSite.from_string(function.final_name, function.path, 0, function.identity)
            for function in functions if (function.path, function.name) in consumed
        )
        yield from _unused(subjects, _ShapeIndexes(indexes, indexes.references + references))


def _unused(
    subjects: set[str], indexes: _ShapeIndexes[FunctionShape],
) -> Iterator[tuple[FunctionShape, str | None]]:
    production = dict(_production_indexes(indexes))
    test_paths = indexes.keys() - production.keys()
    consumers = _test_consumers(indexes, test_paths)
    uses = _production_uses(indexes, production)
    functions = {function.identity: function for function in itertools.chain.from_iterable(
        production[path].functions for path in sorted(production)
    )}
    caller_sets = {identity: _caller_sets(function, uses) for identity, function in functions.items()}
    live = _live_definitions(functions.values(), caller_sets)
    reported = frozenset(caller_sets.keys() - live)
    direct = _direct_tests(functions.values(), consumers)
    predecessors = _predecessors(caller_sets)
    for identity in sorted(reported):
        if functions[identity].path in subjects:
            yield functions[identity], _reaching_test(identity, direct, reported, predecessors)


def _has_direct_test(function: FunctionShape, uses: _ShapeUses) -> bool:
    return function.final_name in uses.tests or function.identity in uses.tests


def _span(function: FunctionShape) -> str:
    return f"{function.path}:{function.start_line}-{function.end_line}"


def _location(function: FunctionShape) -> Location:
    return Location(function.path, function.start_line, function.end_line)


def _number_text(value: float) -> str:
    return f"{value:g}"


def _ptw_findings(shape: _ShapeInput) -> list[Finding]:
    """Each candidate that is a pass-through wrapper with one untested call site."""
    findings = []
    for function in shape.candidates:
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
        if depth > shape.spec.max_chain and shape.judges(chain):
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
            findings.append(Finding(
                subject, 1, _span(candidates[head]), measurement,
                tuple(_location(candidates[key]) for key in chain), rule=f"{ADAPTER.name}/SCC",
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
    tokens: dict[str, tuple[str, ...]] = {}
    by_identity: dict[str, FunctionShape] = {}
    for function in shape.functions:
        by_identity[function.identity] = function
        tokens[function.identity] = function.tokens
    findings = []
    for first, second in _clone_pairs(
        shape.functions, tokens, shape.spec.clone_min_tokens
    ):
        if not shape.judges((first, second)):
            continue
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
    parents: tuple[str, ...]
    subject: str

    @property
    def parent(self) -> str | None:
        """Return the first parent commit, or None for a root commit."""
        return self.parents[0] if self.parents else None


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
    literal_line: int | None

    @property
    def location(self) -> Location:
        if self.literal_line is not None:
            return Location(self.path, self.literal_line, self.literal_line)
        return Location(self.path, self.function.start_line, self.function.end_line)


@dataclass
class _RefactorSources:
    contents: dict[str, dict[str, bytes]] = field(default_factory=lambda: defaultdict(dict))
    origins: dict[str, tuple[str, int | None]] = field(default_factory=dict)
    tests: set[str] = field(default_factory=set)

    def add(
        self, language: str, name: str, content: bytes, origin: tuple[str, int | None], *, is_test: bool,
    ) -> None:
        self.contents[language][name] = content
        self.origins[name] = origin
        if is_test:
            self.tests.add(name)

    def write_hosts(
        self, root: Path, languages: frozenset[str], refused: Mapping[str, str],
    ) -> dict[str, str]:
        """Materialize readable historical hosts for the embedded program reader."""
        hosts: dict[str, str] = {}
        for language in sorted(self.contents.keys() & languages):
            for path, blob in self.contents[language].items():
                if path not in refused:
                    target = root / path
                    target.parent.mkdir(parents=True, exist_ok=True)
                    target.write_bytes(blob)
                    hosts[path] = language
        return hosts


@dataclass
class _TreeRead:
    tests: set[str]
    functions: list[_CodeFunction] = field(default_factory=list)
    reasons: dict[str, str] = field(default_factory=dict)

    def read(self, env: _RefactorEnv, sources: _RefactorSources) -> None:
        """Read each language and attribute each definition to its containing file."""
        def read(
            language: str, driver: ShapeDriver, contents: dict[str, bytes],
        ) -> Iterator[_CodeFunction]:
            refusals: dict[str, str] = {}
            indexes = read_shapes(driver, ShapeSources(
                env.context.root, contents, suites=frozenset(sources.tests.intersection(contents)),
                python_import_roots=env.context.config.python_import_roots, history="definitions",
            ), refusals)
            for name, reason in refusals.items():
                path, _line = sources.origins[name]
                self.reasons[path] = reason.removeprefix(f"{name}: ")
            for name, index in indexes.items():
                path, line = sources.origins[name]
                category = "test" if index.is_test else "production"
                for function in index.functions:
                    yield _CodeFunction(path, category, language, function, line)

        def missing(
            _language: str, contents: dict[str, bytes], error: MeasurementUnavailableError,
        ) -> tuple[Never, ...]:
            self.reasons.update((sources.origins[name][0], str(error)) for name in contents)
            return ()

        self.functions.extend(run_readers(
            dict(sorted(sources.contents.items())), _shape_driver(env.context.language_drivers),
            read, missing=missing,
        ))


@dataclass
class _RefactorState:
    drivers: LanguageRegistry
    totals: Counter[str] = field(default_factory=Counter)
    reasons: dict[str, str] = field(default_factory=dict)

    def copy(self) -> _RefactorState:
        """Keep both maps independent from the running history state."""
        return _RefactorState(self.drivers, self.totals.copy(), self.reasons.copy())

    def apply(self, paths: Iterable[str], tree: _TreeRead) -> list[FunctionDebt]:
        """Update touched paths and retain the production debt for endpoint comparison."""
        for path in paths:
            self.totals.pop(path, None)
            self.reasons.pop(path, None)
        for path in tree.reasons.keys() - tree.tests:
            self.reasons[path] = tree.reasons[path]
        measured = []
        for item in tree.functions:
            if item.category == "production":
                self.totals[item.path] += _decisions(item, self.drivers)
                fn = item.function
                debt = max(0, fn.cc - crap.DEFAULT_CRAP_THRESHOLD)
                body = (item.language, fn.tokens, fn.cc)
                measured.append(FunctionDebt(f"{item.path}:{fn.name}", body, debt))
        return measured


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
        sha, raw_parents, subject = lines
        commits.append(_CommitRecord(sha, tuple(raw_parents.split()), subject))
    return commits


def _diff_entries(repository: Repository, parent: str | None, commit: str) -> list[_DiffEntry]:
    """List the paths one commit changes, with their parent and commit modes."""
    base = parent or repository.run(
        ["hash-object", "-t", "tree", os.devnull], "shape refactor empty tree",
    ).stdout_text.strip()
    records = repository.records(
        ["diff", "--raw", "-z", "--no-renames", base, commit, "--"], "shape refactor diff",
    )
    if len(records) % 2:
        raise GateError("shape refactor diff: expected a path after each raw diff header")
    entries: list[_DiffEntry] = []
    for header, path in zip(records[0::2], records[1::2], strict=True):
        fields = header.split()
        if len(fields) < 5:
            raise GateError(f"shape refactor diff: malformed header {header!r}")
        entries.append(_DiffEntry(path, fields[0].lstrip(":"), fields[1]))
    return entries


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
            blobs[entry.path] = _base_blob(repository, revision, entry.path)
    return blobs


def _blob_kind(context: AdapterContext, path: str, blob: bytes) -> tuple[str | None, str | None]:
    """Classify one blob as production, test or non-code and return its language."""
    source = Source.of_blob(path, blob)
    kind = source.file_class(path, discovery=context.config.discovery)
    if kind is None:
        if {"test", "tests"}.intersection(PurePosixPath(path).parts[:-1]):
            return None, None
        return "production", None
    if not InventoryClasses.is_code(kind):
        return None, None
    return ("test" if InventoryClasses.is_test(kind) else "production"), source.language


@dataclass(frozen=True)
class _RefactorEnv:
    """Shared context, repository handle and reader tables for one refactor range walk."""

    context: AdapterContext
    repository: Repository
    readers: Mapping[str, _ShapeReader]
    embedded_languages: frozenset[str]
    parsers: LanguageRegistry


def _build_refactor_env(
    context: AdapterContext, repository: Repository, driver_for: Callable[[str], ShapeDriver],
) -> _RefactorEnv:
    drivers = _shape_drivers(context.language_drivers, driver_for)
    readers = _shape_readers(context, drivers)
    embedded_languages = frozenset(
        language for language in readers
        if declared_reader(context.language_drivers, embedded_programs.ADAPTER.name, language)
        is not None
    )
    return _RefactorEnv(
        context, repository, readers, embedded_languages, embedded_programs.program_readers(context),
    )


def _read_programs(
    env: _RefactorEnv, root: Path, hosts: Mapping[str, str], tree: _TreeRead,
) -> None:
    if not hosts:
        return
    source = comments.CommentSource(root, CheckDeadline.remaining, 30)
    programs, errors = embedded_programs.measure_programs(
        source, hosts, env.context.language_drivers, env.parsers,
    )
    for error in errors:
        tree.reasons[error.path] = error.text.removeprefix(f"{error.path}: ")
    sources = _RefactorSources()
    for index, (language, _count, text) in enumerate(programs):
        virtual = f"{text.path}.__embedded_{text.line}_{index}"
        try:
            content = text.text.encode("utf-8")
        except UnicodeEncodeError as error:
            tree.reasons[text.path] = f"{language} program at line {text.line}: {error}"
            continue
        sources.add(language, virtual, content, (text.path, text.line), is_test=text.path in tree.tests)
    tree.read(env, sources)


def _read_tree(
    env: _RefactorEnv, blobs: Mapping[str, bytes], *, all_categories: bool,
) -> _TreeRead:
    """Classify and measure every supplied blob of one commit tree."""
    sources = _RefactorSources()
    categories = {"production", "test"} if all_categories else {"production"}
    for path, blob in sorted(blobs.items()):
        category, language = _blob_kind(env.context, path, blob)
        if category in categories:
            sources.add(language or "unknown language", path, blob, (path, None), is_test=category == "test")
    tree = _TreeRead(sources.tests)
    tree.read(env, sources)
    with Scratch.directory(prefix="qg-shape-embedded-") as directory:
        root = Path(directory)
        hosts = sources.write_hosts(root, env.embedded_languages, tree.reasons)
        for path in sources.tests:
            tree.reasons.pop(path, None)
        _read_programs(env, root, hosts, tree)
    return tree


def _adjust_head_state(env: _RefactorEnv, state: _RefactorState, head: str) -> None:
    dirty = _dirty_paths(env.repository, head)
    sources = BaseSources(env.context.root, head)
    blobs = {
        path: sources.blob(path) for path in sorted(dirty) if path in sources.regular_paths
    }
    state.apply(dirty, _read_tree(env, blobs, all_categories=False))


def _propagate_parents(
    env: _RefactorEnv, commit_sha: str, parents: Sequence[str],
    state: _RefactorState, states: dict[str, _RefactorState],
) -> None:
    for index, parent in enumerate(parents):
        branch = state if index == len(parents) - 1 else state.copy()
        entries = _diff_entries(env.repository, parent, commit_sha)
        blobs = _blobs_at(env.repository, parent, entries, old=True)
        branch.apply(
            [entry.path for entry in entries],
            _read_tree(env, blobs, all_categories=False),
        )
        states[parent] = branch


def _visit_refactor(
    env: _RefactorEnv, commit: _CommitRecord, current: _RefactorState,
    states: dict[str, _RefactorState], needed: AbstractSet[str],
) -> tuple[Finding | None, list[_RefactorUnmeasured], JsonObject]:
    extra = _unvisited_needed(commit.parents[1:], needed, states)
    branch_base = current.copy() if extra else None
    entries = _diff_entries(env.repository, commit.parent, commit.sha)
    paths = [entry.path for entry in entries]
    commit_read = _read_tree(
        env, _blobs_at(env.repository, commit.sha, entries, old=False), all_categories=True,
    )
    commit_state = current.copy()
    commit_state.apply(paths, commit_read)
    parent_read = _read_tree(
        env, _blobs_at(env.repository, commit.parent, entries, old=True), all_categories=True,
    )
    current.apply(paths, parent_read)
    outcome = _evaluate_refactor(commit, current, commit_state, parent_read, commit_read)
    if _unvisited_needed(commit.parents[:1], needed, states):
        assert commit.parent is not None
        states[commit.parent] = current
    if branch_base is not None:
        _propagate_parents(env, commit.sha, extra, branch_base, states)
    return outcome


def _judge_commits(
    env: _RefactorEnv, commits: Sequence[_CommitRecord], head: str, state: _RefactorState,
) -> tuple[list[Finding], list[_RefactorUnmeasured], list[JsonObject]]:
    """Judge each refactor commit against its first parent along the commit graph."""
    needed = _needed_commits(commits)
    states: dict[str, _RefactorState] = {}
    states[head] = state
    findings: list[Finding] = []
    unmeasured: list[_RefactorUnmeasured] = []
    rows: list[JsonObject] = []
    for commit in commits:
        if commit.sha not in needed:
            continue
        current = states.pop(commit.sha)
        if not commit.subject.startswith(REFACTOR_PREFIX):
            _propagate_parents(
                env, commit.sha, _unvisited_needed(commit.parents, needed, states), current, states,
            )
            continue
        finding, commit_unmeasured, row = _visit_refactor(env, commit, current, states, needed)
        rows.append(row)
        unmeasured.extend(commit_unmeasured)
        if finding is not None:
            findings.append(finding)
    return findings, unmeasured, rows


def _head_state(
    env: _RefactorEnv, shapes: Sequence[_ShapeInput],
) -> tuple[_RefactorState, ComplexityTotals]:
    """Sum production decisions by path, including programs in unchanged files."""
    state = _RefactorState(env.context.language_drivers)
    tree = _TreeRead(set())
    paths: list[str] = []
    for shape in shapes:
        paths.extend(shape.paths)
        for function in shape.functions:
            tree.functions.append(_CodeFunction(function.path, "production", shape.language, function, None))
    hosts = {
        path: language for path, language in env.context.registered_languages(paths).items()
        if language in env.embedded_languages
    }
    _read_programs(env, env.context.root, hosts, tree)
    facts = state.apply((), tree)
    excess = sum(item.debt for item in facts)
    return state, ComplexityTotals(state.totals.total(), excess, tuple(facts))


def _match_functions[Function](
    parent: Sequence[Function], commit: Sequence[Function], key: Callable[[Function], Hashable],
    body: Callable[[Function], Hashable] | None = None,
) -> tuple[list[tuple[Function, Function]], list[Function], list[Function]]:
    """Reserve unchanged bodies within a name before pairing remaining occurrences."""
    pairs: list[tuple[Function, Function]] = []
    if body is not None:
        pairs, parent, commit = _match_functions(parent, commit, lambda item: (key(item), body(item)))
    buckets: dict[Hashable, deque[Function]] = {}
    for item in parent:
        buckets.setdefault(key(item), deque()).append(item)
    remaining: list[Function] = []
    for item in commit:
        bucket = buckets.get(key(item))
        if bucket:
            pairs.append((bucket.popleft(), item))
        else:
            remaining.append(item)
    leftover = list(itertools.chain.from_iterable(buckets.values()))
    return pairs, leftover, remaining


def _decisions(item: _CodeFunction, drivers: LanguageRegistry) -> int:
    """Skip nested decisions already included in an enclosing function."""
    if drivers[item.language].nested_cc_included and item.function.binding_scope is None:
        return 0
    return item.function.cc - 1


def _rose_entry(before: _CodeFunction | None, after: _CodeFunction) -> Iterator[_RefactorEntry]:
    """Describe a new production function or a rise involving production."""
    if after.category != "production" and (before is None or before.category != "production"):
        return
    payload: JsonObject = {
        "identity": after.function.identity, "file": after.path, "name": after.function.name,
    }
    if before is None:
        payload.update(change="added", cc=after.function.cc)
        yield payload, f"added {after.function.identity} CC {after.function.cc}", after
        return
    if after.function.cc <= before.function.cc:
        return
    payload.update(change="rose", cc_before=before.function.cc, cc_after=after.function.cc)
    yield payload, f"rose {after.function.identity} CC {before.function.cc} -> {after.function.cc}", after


def _move_effects(
    drivers: LanguageRegistry,
    pairs: Sequence[tuple[_CodeFunction, _CodeFunction]],
) -> tuple[int, int, list[_RefactorEntry]]:
    """Credit just the test side of each crossing, once per enclosing span."""
    entries: list[_RefactorEntry] = []
    moved: list[tuple[int, _CodeFunction]] = []
    for pair in pairs:
        entries.extend(_rose_entry(*pair))
        categories = pair[0].category, pair[1].category
        if categories[0] != categories[1]:
            side = categories.index("test")
            moved.append((side, pair[side]))
    totals = [0, 0]
    ends: dict[tuple[int, str], int] = defaultdict(int)
    for side, item in sorted(moved, key=lambda pair: pair[1].function.start_line):
        fn = item.function
        key = side, fn.path
        if drivers[item.language].nested_cc_included:
            if fn.start_line <= ends[key]:
                continue
            ends[key] = fn.end_line
        totals[side] += fn.cc - 1
    return totals[0], totals[1], entries


def _unmeasured_records(
    commit: _CommitRecord, parent: Mapping[str, str], current: Mapping[str, str],
) -> list[_RefactorUnmeasured]:
    """Deduplicate the unmeasured sources of one comparison."""
    paths = parent.keys() | current.keys()
    records: list[_RefactorUnmeasured] = []
    for path in sorted(paths):
        trees: list[str] = []
        reasons: list[str] = []
        if path in parent:
            trees.append("parent")
            reasons.append(parent[path])
        if path in current:
            trees.append("commit")
            reasons.append(current[path])
        records.append(_RefactorUnmeasured(path, commit.sha, tuple(trees), "; ".join(reasons)))
    return records


def _refactor_finding(
    commit: _CommitRecord, before: int, after: int,
    entries: Sequence[_RefactorEntry], functions: list[JsonObject],
) -> Finding:
    """Build the finding for one refactor commit whose total complexity rose."""
    detail = "; ".join(item[1] for item in entries)
    parent_text = f" parent {commit.parent}" if commit.parent is not None else ""
    subject = (
        f"RC commit {commit.sha}{parent_text} ({commit.subject}): total complexity "
        f"{before} -> {after} exceeds parent total {before}; added or risen: {detail}; "
        "expected remove duplication, turn branches into data, or delete code, never relabel "
        "the commit as a behaviour change"
    )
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
    locations = tuple(item.location for _payload, _text, item in entries)
    location = str(locations[0]) if locations else commit.sha
    return Finding(
        subject, 1, location, measurement, locations,
        rule=f"{ADAPTER.name}/{_REFACTOR_RULE}",
    )


def _evaluate_refactor(
    commit: _CommitRecord,
    parent_state: _RefactorState,
    commit_state: _RefactorState,
    parent_read: _TreeRead,
    commit_read: _TreeRead,
) -> tuple[Finding | None, list[_RefactorUnmeasured], JsonObject]:
    """Compare one refactor commit's totals with its parent."""
    before = parent_state.totals.total()
    after = commit_state.totals.total()
    unmeasured = _unmeasured_records(
        commit, parent_state.reasons | parent_read.reasons, commit_state.reasons | commit_read.reasons,
    )
    if unmeasured:
        return None, unmeasured, {
            "commit": commit.sha,
            "subject": commit.subject,
            "parent": commit.parent,
            "status": "not measured",
            "unmeasured": [
                {"path": item.path, "trees": list(item.trees), "reason": item.reason}
                for item in unmeasured
            ],
        }
    parent_read.functions.sort(key=lambda item: (item.path, item.function.identity, item.category))
    commit_read.functions.sort(key=lambda item: (item.path, item.function.identity, item.category))
    pairs, parent_left, commit_left = _match_functions(
        parent_read.functions, commit_read.functions, lambda item: (item.path, item.function.name),
        lambda item: (item.language, item.function.tokens, item.function.cc),
    )
    exact, parent_left, commit_left = _match_functions(
        parent_left, commit_left, lambda item: (item.language, item.function.definition),
    )
    named, _parent_left, commit_left = _match_functions(
        parent_left, commit_left,
        lambda item: (item.category, item.language, item.function.final_name),
    )
    parent_extra, commit_extra, entries = _move_effects(
        commit_state.drivers, [*pairs, *exact, *named],
    )
    for item in commit_left:
        entries.extend(_rose_entry(None, item))
    entries.sort(key=itemgetter(1))
    before += parent_extra
    after += commit_extra
    functions = []
    for payload, _text, _item in entries:
        functions.append(payload)
    row: JsonObject = {
        "commit": commit.sha,
        "subject": commit.subject,
        "parent": commit.parent,
        "status": "pass",
        "total_before": before,
        "total_after": after,
        "functions": functions,
    }
    finding = None
    if after > before:
        row["status"] = "fail"
        finding = _refactor_finding(commit, before, after, entries, functions)
    return finding, [], row


def _record_missing_readers(
    context: AdapterContext,
    readers: Mapping[str, _ShapeReader],
    state: _RefactorState,
) -> None:
    """Mark production files whose language cannot supply complexity in the baseline."""
    for path in context.files:
        name = context.classes.get(path)
        if not InventoryClasses.is_code(name) or InventoryClasses.is_test(name):
            continue
        if name not in readers:
            state.reasons[path] = f"{name}: shape facts not measured"


def _dirty_paths(repository: Repository, head: str) -> set[str]:
    """List every working-tree change against HEAD, including ignored index flags."""
    operation = "shape refactor working tree"
    return set(repository.changed_paths(head, operation)) | set(
        repository.untracked_files(operation)
    )


def _needed_commits(commits: Sequence[_CommitRecord]) -> set[str]:
    """Select commits that are refactors or can reach one along parent links in range."""
    needed: set[str] = set()
    for commit in reversed(commits):
        if commit.subject.startswith(REFACTOR_PREFIX) or any(
            parent in needed for parent in commit.parents
        ):
            needed.add(commit.sha)
    return needed


def _unvisited_needed(
    parents: Sequence[str], needed: AbstractSet[str], states: Mapping[str, _RefactorState],
) -> list[str]:
    return [
        parent for parent in dict.fromkeys(parents)
        if parent in needed and parent not in states
    ]


RULES: tuple[Callable[[_ShapeInput], list[Finding]], ...] = (
    _ptw_findings, _scc_findings, _rfb_findings,
)


def _findings(shape: _ShapeInput) -> list[Finding]:
    """One finding per violation of any rule, in subject order."""
    findings = [finding for rule in RULES for finding in rule(shape)]
    findings.sort(key=lambda item: item.subject)
    return findings


def _run_shape(context: AdapterContext) -> CheckResult:
    """Measure selected definitions and evaluate function structure against the judged base."""
    run = CheckRun(context.check, context.prefix)
    spec = context.check.spec
    assert isinstance(spec, _ShapeSpec)
    try:
        base = context.base_override.for_scope(context.root, DEFAULT_BASE)
        CheckDeadline.mark("shape analysis")
        driver_for = _shape_driver(context.language_drivers)
        shapes = _shape_inputs(context, base, driver_for=driver_for)
        repository = Repository(context.root)
        env = _build_refactor_env(context, repository, driver_for)
        state, complexity = _head_state(env, shapes)
        unreadable = "; ".join(state.reasons.values())
        committed = _range_commits(context.root, base.commit)
        head = repository.run(
            ["rev-parse", "--verify", "HEAD^{commit}"], "shape refactor HEAD",
        ).stdout_text.strip()
        if not _needed_commits(committed):
            dirty = not repository.worktree_clean(head, "shape refactor working tree")
            refactor = _RefactorReport(dirty=dirty, active=dirty)
        else:
            dirty = bool(_dirty_paths(repository, head))
            _record_missing_readers(context, env.readers, state)
            if dirty:
                _adjust_head_state(env, state, head)
            findings, unmeasured, rows = _judge_commits(env, committed, head, state)
            refactor = _RefactorReport(
                findings=tuple(findings), unmeasured=tuple(unmeasured), rows=tuple(rows),
                dirty=dirty, active=True,
            )
    except (GateError, MeasurementUnavailableError, OSError, ValueError) as error:
        return run.misconfigured(error)
    CheckDeadline.mark("shape rules")
    functions = set(itertools.chain.from_iterable(shape.functions for shape in shapes))
    findings = sorted(
        [*itertools.chain.from_iterable(map(_findings, shapes)), *refactor.findings],
        key=lambda item: item.subject,
    )
    measurement = _shape_measurement(shapes, base, len(functions), refactor)
    summary = f"{len(functions)} functions measured"
    result = run.judge(findings, summary, measurement)
    result.complexity = complexity
    _record_shape_gaps(result, shapes, refactor)
    _withhold_pass(result, refactor, unreadable)
    return result


def _withhold_pass(result: CheckResult, report: _RefactorReport, unreadable: str) -> None:
    """Report a clean result as unsupported when a judged commit could not be measured."""
    if unreadable:
        result.complexity = None
    reason = unreadable or "; ".join(
        f"{item.path}: not measured ({item.reason})" for item in report.unmeasured
    )
    if reason and result.outcome == CheckOutcome.PASS:
        result.outcome = "unsupported"
        result.execution = "not_run"
        result.satisfied = False
        result.reason = reason


_WORKING_TREE_REASON = "working tree changes have no commit subject"


def _refactor_fields(report: _RefactorReport) -> Measurement:
    """Expose the refactor range rows, unmeasured files and dirty-tree note."""
    fields: dict[str, MeasurementValue] = {}
    if report.active:
        fields["refactor_commits"] = list(report.rows)
    if report.unmeasured:
        fields["refactor_unmeasured"] = [
            {
                "path": item.path,
                "commit": item.commit,
                "trees": list(item.trees),
                "reason": item.reason,
            }
            for item in report.unmeasured
        ]
    if report.dirty:
        fields["working_tree"] = {
            "judged": False,
            "reason": _WORKING_TREE_REASON,
        }
    return fields


def _record_shape_gaps(
    result: CheckResult, shapes: Sequence[_ShapeInput], refactor: _RefactorReport,
) -> None:
    gaps = (
        (_WORKING_TREE_REASON, int(refactor.dirty), "working_tree"),
        *((item.reason, 1, "refactor_unmeasured") for item in refactor.unmeasured),
        ("unresolved calls", sum(len(shape.unresolved_calls) for shape in shapes), "unresolved_calls"),
    )
    for reason, count, source in gaps:
        if count:
            result.record_gap(reason, count, source=source)


def _shape_measurement(
    shapes: list[_ShapeInput], base: DiffBase, count: int,
    report: _RefactorReport,
) -> Measurement:
    measurement: Measurement = {
        "functions": count,
        ResultField.ADDED: sum(len(shape.added) for shape in shapes),
        "base": base.measurement(),
        **_refactor_fields(report),
    }
    sites = itertools.chain.from_iterable(map(attrgetter("unresolved_calls"), shapes))
    unresolved: list[Measurement] = [
        {"file": site.path, "line": site.line, "target": site.target} for site in sites
    ]
    if unresolved:
        return {**measurement, "unresolved_calls": unresolved}
    return measurement


def _shape_driver(registry: LanguageRegistry) -> Callable[[str | None], ShapeDriver]:
    """Bind shape measurement to the supplied language records."""
    return Languages(registry).reader("shape_facts")


_SHAPE_REASON = "not derived: no recorded origin; derivation is queue row GTD"


ADAPTER = AdapterDescriptor(
    "shape",
    (),
    _parse_spec,
    _run_shape,
    can_skip_empty_selection=lambda _context: False,
    budget=lambda _spec: 2 * CHECK_BUDGET_SECONDS,
    location_coverage="complete",
    read_only_shapes=True,
    runs_suite=False,
    judges_tests=False,
    judges_non_code=False,
    measures="tree",
    affected_by_change=True,
    compares=(
        "RC compares each refactor commit's decisions with its parent, and complexity compares "
        "total production decisions and excess against the other endpoint"
    ),
    profile_rule=ProfileRule(
        0, "shape_facts", required=True, coverage_priority=16,
        limits=(
            ("max_chain", DEFAULT_MAX_CHAIN),
            ("clone_min_tokens", DEFAULT_CLONE_MIN_TOKENS),
            ("clone_similarity", DEFAULT_CLONE_SIMILARITY),
        ),
        limit_reasons={
            "max_chain": _SHAPE_REASON,
            "clone_min_tokens": _SHAPE_REASON,
            "clone_similarity": _SHAPE_REASON,
        },
        spread_exceptions={
            "max_chain": "uncovered after retiring shape/CPF: single-tree SCC stops at fan-out",
            "clone_min_tokens": (
                "uncovered after retiring shape/CPF: decision totals ignore straight-line duplicate bodies"
            ),
            "clone_similarity": (
                "uncovered after retiring shape/CPF: decision totals ignore straight-line duplicate bodies"
            ),
        },
    ),
    layer=Layer.SHAPE,
    guidance=AdapterGuidance(
        principle=(
            "Improve the shape of a change by removing duplication and giving each abstraction a real "
            "purpose."
        ),
        fixes=(
            "Delete unnecessary code, inline it or move it back to the caller, then merge related code.",
            "Replace cloned behavior with one cohesive implementation.",
            "Shorten single-caller chains and keep a helper only when it owns a clear responsibility.",
            "Remove duplication, turn branches into data, or delete code instead of raising total "
            "decisions.",
        ),
        refused=(
            "Shattering a duplicate into smaller clones.",
            "Adding decisions while splitting a function across helpers.",
            "Relabelling a refactor commit as a behaviour change to let its total decisions rise.",
        ),
    ),
    rules=(
        *CatalogRule.catalog(
            ("python", "lisp", "bash"), "PTW-SU", "SCC", "RFB", unit=CatalogRule.OCCURRENCES,
        ),
        *CatalogRule.catalog(
            ("python", "lisp", "bash"), _REFACTOR_RULE,
            compares="each refactor commit's production decisions with its first parent",
            comparison_only=True, unit=CatalogRule.OCCURRENCES,
        ),
        *CatalogRule.catalog(
            ("python", "lisp", "bash"), COMPLEXITY_RULE,
            compares="total production decisions and excess against the other endpoint",
            comparison_only=True, unit=CatalogRule.EXCESS,
        ),
    ),
)


def added_literals(context: AdapterContext, base: str) -> Iterator[tuple[str, int, str]]:
    """Yield exact production string values that start on a line added since the base."""
    diff = _diff_lines(context.root, base)
    kinds = context.registered_languages(sorted(diff.paths.intersection(context.inventory_files)))
    drivers = _shape_drivers(kinds.values(), _shape_driver(context.language_drivers))
    readers = _shape_readers(context, drivers)
    for indexes in _read_current_shape(context.root, readers, _current_paths(kinds, drivers)).values():
        for path, index in _production_indexes(indexes):
            for value, line in index.strings:
                if path in diff.whole or line in diff.added.get(path, ()):
                    yield path, line, value


def production_totals(context: AdapterContext) -> tuple[int, int]:
    """Count production decisions including embedded programs and physical lines of host files."""
    repository = Repository(context.root)
    environment = _build_refactor_env(context, repository, _shape_driver(context.language_drivers))
    blobs = {}
    lines = 0
    for path in context.production_paths:
        content = repository.read_input(path)
        if content is None:
            raise MeasurementUnavailableError(f"{path}: missing production file")
        blobs[path] = content
        lines += len(content.splitlines())
    tree = _read_tree(environment, blobs, all_categories=False)
    if tree.reasons:
        raise MeasurementUnavailableError(str(tree.reasons))
    complexity = sum(_decisions(item, context.language_drivers) for item in tree.functions)
    return complexity, lines
