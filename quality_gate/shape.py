"""Function-shape checks: CRAP-payoff fragmentation, pass-through wrappers,
single-caller chains and repeated function bodies.

One parse of the selected production files feeds four structural rules, and the
judged commit range feeds the refactor total-complexity rule.  A finding is a
violation of a rule's predicate, reported as value 1 against threshold 0, so any
finding fails the check: there is no baseline key and no suppression.  A missing
or invalid input is a configuration error, never a skipped rule.
"""
from __future__ import annotations

import contextlib
import difflib
import itertools
import re
from collections import ChainMap, Counter, defaultdict, deque
from collections.abc import (
    Callable, Container, Hashable, Iterable, Iterator, Mapping, Sequence, Set as AbstractSet,
)
from contextvars import ContextVar
from dataclasses import dataclass, field, replace
from functools import cached_property
from operator import attrgetter
from pathlib import Path, PurePosixPath
from typing import Final, Never

from .fails_first import REFACTOR_PREFIX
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
from .policy import GateError, Layer, ParsedSpec, RULE_FIELD, RawTable
from .consumers import measure_consumers
from .thresholds import Finding, Location
from .runner import CheckDeadline, RunResult, Scratch, Workers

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


def _group_by_use_key(
    sites_by_name: Mapping[str, tuple[CallSite, ...]],
) -> dict[tuple[str, str | None], tuple[CallSite, ...]]:
    grouped: dict[tuple[str, str | None], list[CallSite]] = {}
    for name, sites in sites_by_name.items():
        for site in sites:
            grouped.setdefault((name, site.use_key), []).append(site)
    return {key: tuple(matches) for key, matches in grouped.items()}


def _matching_sites(
    by_key: Mapping[tuple[str, str | None], tuple[CallSite, ...]], function: FunctionShape,
) -> Iterable[CallSite]:
    name = function.final_name
    by_id = by_key.get((name, function.identity), ())
    if function.identity == name:
        return by_id
    by_name = by_key.get((name, name), ())
    if not by_id:
        return by_name
    if not by_name:
        return by_id
    return itertools.chain(by_id, by_name)


@dataclass(frozen=True)
class _ShapeUses:
    calls: dict[str, tuple[CallSite, ...]] = field(default_factory=dict)
    tests: frozenset[str] = frozenset()
    references: dict[str, tuple[CallSite, ...]] = field(default_factory=dict)
    unresolved: tuple[CallSite, ...] = ()

    @cached_property
    def _calls_by_key(self) -> dict[tuple[str, str | None], tuple[CallSite, ...]]:
        return _group_by_use_key(self.calls)

    @cached_property
    def _references_by_key(self) -> dict[tuple[str, str | None], tuple[CallSite, ...]]:
        return _group_by_use_key(self.references)

    def calls_for(self, function: FunctionShape) -> Iterable[CallSite]:
        """Select calls whose name and resolved target can match FUNCTION."""
        return _matching_sites(self._calls_by_key, function)

    def references_for(self, function: FunctionShape) -> Iterable[CallSite]:
        """Select value references whose name and resolved target can match FUNCTION."""
        return _matching_sites(self._references_by_key, function)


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


type _ShapeCacheKey = tuple[int, Path, tuple[str, ...], frozenset[str], tuple[str, ...]]
_CURRENT_SHAPES: ContextVar[dict[_ShapeCacheKey, _ShapeIndexes[FunctionShape]] | None] = (
    ContextVar("current_shapes", default=None)
)


@contextlib.contextmanager
def current_shape_cache() -> Iterator[None]:
    """Reuse immutable working-tree shape indexes across read-only checks within one run."""
    token = _CURRENT_SHAPES.set({})
    try:
        yield
    finally:
        _CURRENT_SHAPES.reset(token)


def clear_current_shape_cache() -> None:
    """Discard cached working-tree shape indexes when the checkout may have changed."""
    if (cache := _CURRENT_SHAPES.get()) is not None:
        cache.clear()


@dataclass(frozen=True)
class _ShapeReader:
    driver: ShapeDriver
    suites: frozenset[str]
    python_import_roots: tuple[str, ...]

    def read(self, root: Path, sources: Mapping[str, bytes | None]) -> _ShapeIndexes[FunctionShape]:
        cache = (
            _CURRENT_SHAPES.get()
            if sources and all(value is None for value in sources.values())
            else None
        )
        key: _ShapeCacheKey | None = (
            (id(self.driver), root, tuple(sorted(sources)), self.suites, self.python_import_roots)
            if cache is not None
            else None
        )
        if cache is not None and key is not None and key in cache:
            return cache[key]
        request = ShapeSources(
            root, sources, suites=self.suites, python_import_roots=self.python_import_roots,
            origins=False,
        )
        files = self.driver(request) if sources else {}
        indexes = _ShapeIndexes(files, tuple(site for index in files.values() for site in index.references))
        if cache is not None and key is not None:
            cache[key] = indexes
        return indexes


@dataclass(frozen=True, kw_only=True)
class _ShapeCorpus:
    production: list[str]
    current: _ShapeIndexes[FunctionShape]
    historical: _ShapeIndexes[FunctionShape]
    diff: _Diff
    changed_only: bool = False


def _shape_input(
    spec: _ShapeSpec,
    limit: float,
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
    return _ShapeInput(functions, _base_complexities(base_functions), added,
                      current, spec, limit, tuple(scoped), current.unresolved, affected)


_STRING_NAME = re.compile(r"[\w-]+(?:\.[\w-]+)*")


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
    spellings = names.keys() & set(_STRING_NAME.findall(value))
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
        if language in readable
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


def _read_current_shape(
    root: Path, readers: Mapping[str, _ShapeReader], paths: Mapping[str, list[str]],
) -> dict[str, _ShapeIndexes[FunctionShape]]:
    sources = {language: dict.fromkeys(files) for language, files in paths.items()}
    return _read_shape_revision(root, readers, sources)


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
        context.config, context.check, context.files, context.classes,
        context.language_drivers,
    )
    kinds = context.registered_languages(context.inventory_files)
    selected_kinds = context.registered_languages(selected)
    sources = BaseSources(context.root, base.commit)
    before_paths = selected_kinds.keys() & diff.paths
    if context.changed_only:
        paths = sources.repository.live_diff_paths(base.commit, "shape preflight")
        diff = replace(diff, paths=diff.paths.union(paths))
        before_paths = set(diff.paths)
    historical = _base_inputs(sources, before_paths)
    drivers = _shape_drivers({*kinds.values(), *historical}, driver_for)
    selected_paths = _current_paths(selected_kinds, drivers)
    active = selected_paths.keys() or historical.keys() & drivers.keys()
    if not active:
        return []
    readers = _shape_readers(context, drivers)
    current = _read_current_shape(context.root, readers, _current_paths(kinds, readers))
    previous = _historical_indexes(context, readers, historical, current)
    return [
        replace(_shape_input(
            spec, limit,
            corpus=_ShapeCorpus(
                production=selected_paths.get(language, []),
                current=_with_string_references(current[language], current),
                historical=previous[language],
                diff=diff,
                changed_only=context.changed_only,
            ),
        ), language=language, test_paths=context.test_paths)
        for language in sorted(active)
    ]


def _single_call_site(shape: _ShapeInput, function: FunctionShape) -> CallSite | None:
    """Return the sole outside call when there are no other outside uses."""
    values = (
        reference for reference in shape.uses.references_for(function)
        if not reference.direct_callee
    )
    if any(_outside_sites(values, function)):
        return None
    sites = list(_outside_sites(shape.uses.calls_for(function), function))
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
        _outside_sites(uses.calls_for(function), function),
        _outside_sites(uses.references_for(function), function),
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


@dataclass
class UnusedEvidence:
    """Keep unreachable lines and gaps alongside definition reachability."""
    unreachable: list[Location] = field(default_factory=list)
    missing: set[str] = field(default_factory=set)
    unresolved: list[CallSite] = field(default_factory=list)

    def collect(
        self, languages: Mapping[str, str], indexes: Mapping[str, FileIndex[FunctionShape]],
    ) -> None:
        """Record what the selected files reveal about control flow and call targets."""
        for path, language in languages.items():
            index = indexes[path]
            self.unresolved.extend(site for site in index.calls if site.unresolved)
            if index.unreachable is None:
                self.missing.add(language)
            else:
                self.unreachable.extend(Location(path, line, line) for line in index.unreachable)

    def record_gaps(self, result: CheckResult) -> None:
        """Distinguish missing readers from unresolved call sites."""
        if self.unresolved:
            result.record_gap("unresolved calls", len(self.unresolved), source="unresolved_calls")
        for language in sorted(self.missing):
            result.record_gap(f"{language} unreachable statements", 1)


def unused_definitions(
    context: AdapterContext, *, evidence: UnusedEvidence | None = None,
) -> Iterator[tuple[FunctionShape, str | None]]:
    """Name each selected definition without live production reach and its reaching test."""
    consumed_by, _ = measure_consumers(context)
    for subjects, indexes in _current_shape_indexes(context):
        if evidence is not None:
            evidence.collect(context.registered_languages(sorted(subjects)), indexes)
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


def _cpf_target_finding(
    shape: _ShapeInput, helper: FunctionShape,
    target: tuple[int, FunctionShape] | None,
) -> Finding | None:
    if target is None:
        return None
    if not any(item.identity == helper.identity for item in shape.added):
        return None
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
    return Finding(
        subject, 1, _span(function), measurement,
        (_location(function), _location(helper)), rule=f"{ADAPTER.name}/CPF",
    )


def _cpf_findings(shape: _ShapeInput) -> list[Finding]:
    """Each untested single-use helper, and each added one inside a payoff target."""
    targets = _cpf_targets(shape)
    findings = []
    for helper in shape.candidates:
        site = _cpf_call_site(shape, helper)
        if site is None:
            continue
        target_finding = _cpf_target_finding(shape, helper, targets.get(site.caller))
        if target_finding is not None:
            findings.append(target_finding)
            continue
        if not helper.is_method and site.path == helper.path:
            findings.extend(_same_file_cpf_findings(shape, helper, site))
            continue
        subject = (
            f"CPF {helper.identity} -> {site.caller} (1 call site, no direct "
            "test; limit 1 call site with no direct test; expected a direct "
            "test, a second caller, or the function to stay with its caller)"
        )
        measurement: JsonObject = {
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
    if first == second:
        return len(first)
    return difflib.SequenceMatcher(None, first, second, autojunk=False).find_longest_match(
        0, len(first), 0, len(second),
    ).size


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
    totals: Counter[str] = field(default_factory=Counter)
    reasons: dict[str, str] = field(default_factory=dict)

    def copy(self) -> _RefactorState:
        """Keep both maps independent from the running history state."""
        return _RefactorState(self.totals.copy(), self.reasons.copy())

    def apply(self, paths: Iterable[str], tree: _TreeRead) -> None:
        """Replace the touched paths with their production complexity and read failures."""
        for path in paths:
            self.totals.pop(path, None)
            self.reasons.pop(path, None)
        for path in tree.reasons.keys() - tree.tests:
            self.reasons[path] = tree.reasons[path]
        for item in tree.functions:
            if item.category == "production":
                self.totals[item.path] += item.function.cc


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
    counts: dict[str, int] = field(default_factory=dict)
    outside: int = 0


type _RefactorEntry = tuple[JsonObject, str, _CodeFunction]


def _blobs_at(
    repository: Repository, revision: str | None, entries: Sequence[Repository.DiffEntry], *, old: bool,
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
        entries = env.repository.raw_diff(parent, commit_sha, "shape refactor diff")
        blobs = _blobs_at(env.repository, parent, entries, old=True)
        branch.apply(
            [entry.path for entry in entries],
            _read_tree(env, blobs, all_categories=False),
        )
        states[parent] = branch


def _visit_refactor(
    env: _RefactorEnv, commit: Repository.Commit, current: _RefactorState,
    states: dict[str, _RefactorState], needed: AbstractSet[str],
) -> tuple[Finding | None, list[_RefactorUnmeasured], JsonObject]:
    extra = _unvisited_needed(commit.parents[1:], needed, states)
    branch_base = current.copy() if extra else None
    entries = env.repository.raw_diff(commit.parent, commit.sha, "shape refactor diff")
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
    env: _RefactorEnv, commits: Sequence[Repository.Commit], head: str, state: _RefactorState,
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


def _head_state(env: _RefactorEnv, shapes: Sequence[_ShapeInput]) -> _RefactorState:
    """Sum production complexity by path, including programs in unchanged files."""
    state = _RefactorState()
    paths: list[str] = []
    for shape in shapes:
        paths.extend(shape.paths)
        for function in shape.functions:
            state.totals[function.path] += function.cc
    hosts = {
        path: language for path, language in env.context.registered_languages(paths).items()
        if language in env.embedded_languages
    }
    tree = _TreeRead(set())
    _read_programs(env, env.context.root, hosts, tree)
    state.apply((), tree)
    return state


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


def _cross_extras(before: _CodeFunction, after: _CodeFunction) -> tuple[int, int]:
    """Count the complexity a category-crossing move needs on both sides."""
    if before.category == after.category:
        return 0, 0
    if before.category == "production":
        return 0, after.function.cc
    return before.function.cc, 0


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
            payload: JsonObject = {
                "change": "added",
                "identity": after.function.identity,
                "file": after.path,
                "name": after.function.name,
                "cc": after.function.cc,
            }
            entries.append((payload, f"added {after.function.identity} CC {after.function.cc}", after))
    entries.sort(key=lambda item: item[1])
    return parent_extra, commit_extra, entries


def _unmeasured_records(
    commit: Repository.Commit, parent: Mapping[str, str], current: Mapping[str, str],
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
    commit: Repository.Commit, before: int, after: int,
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
    commit: Repository.Commit,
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
    pairs, parent_left, commit_left = _match_functions(
        parent_read.functions, commit_read.functions, lambda item: item.function.identity,
    )
    exact, parent_left, commit_left = _match_functions(
        parent_left, commit_left, lambda item: (item.language, item.function.definition),
    )
    named, _parent_left, commit_left = _match_functions(
        parent_left, commit_left,
        lambda item: (item.category, item.language, item.function.final_name),
    )
    parent_extra, commit_extra, entries = _move_effects([*pairs, *exact, *named], commit_left)
    before += parent_extra
    after += commit_extra
    functions = [item[0] for item in entries]
    row: JsonObject = {
        "commit": commit.sha,
        "subject": commit.subject,
        "parent": commit.parent,
        "status": "fail" if after > before else "pass",
        "total_before": before,
        "total_after": after,
        "functions": functions,
    }
    if after <= before:
        return None, [], row
    return _refactor_finding(commit, before, after, entries, functions), [], row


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


def _needed_commits(commits: Sequence[Repository.Commit]) -> set[str]:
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


_SPLIT_RULE = "GSPLIT"


@dataclass(frozen=True)
class _Trace:
    path: str
    line: int
    current: str
    name: str


@dataclass(frozen=True)
class _Extraction:
    commit: str
    caller: str
    before: int
    after: int
    helpers: dict[str, int]
    standing: str


@dataclass
class _History:
    origins: dict[str, list[_Trace]] = field(default_factory=lambda: defaultdict(list))
    splits: list[_Extraction] = field(default_factory=list)
    missing: list[_RefactorUnmeasured] = field(default_factory=list)
    outside: int = 0

    def extend(self, other: _History) -> None:
        for commit, traces in other.origins.items():
            self.origins[commit].extend(traces)
        self.splits.extend(other.splits)
        self.missing.extend(other.missing)
        self.outside += other.outside

    def attribute(self, result: RunResult, wanted: dict[int, list[_Trace]]) -> None:
        """Translate requested declaration lines through the ranges in incremental blame."""
        for match in _BLAME_BLOCK.finditer(result.stdout_text):
            commit, original, start, length, source = match.groups()
            first = int(start)
            for line in wanted.keys() & range(first, first + int(length)):
                for trace in wanted.pop(line):
                    self.origins[commit].append(replace(
                        trace, path=source, line=int(original) + line - first,
                    ))
        if wanted or result.output_truncated:
            raise MeasurementUnavailableError(f"incomplete blame for lines {sorted(wanted)}")

    def trace(self, repository: Repository, revision: str, traces: Iterable[_Trace]) -> None:
        """Follow declaration lines to their last edit, including across file renames."""
        files: dict[str, dict[int, list[_Trace]]] = defaultdict(lambda: defaultdict(list))
        for trace in traces:
            files[trace.path][trace.line].append(trace)
        for path, wanted in files.items():
            lines = [f"-L{line},{line}" for line in sorted(wanted)]
            try:
                result = repository.run(
                    ["blame", "--incremental", *lines, revision, "--", path],
                    f"GSPLIT blame {revision}:{path}",
                )
                self.attribute(result, wanted)
            except (GitInspectionError, MeasurementUnavailableError) as error:
                self.missing.append(_RefactorUnmeasured(path, revision, ("commit",), str(error)))


_BLAME_BLOCK = re.compile(
    r"^([0-9a-f]+) (\d+) (\d+) (\d+)\n(?:[a-z-]+ .*\n|boundary\n)*?filename (.+)$",
    re.MULTILINE,
)


def _sole_caller(function: FunctionShape, uses: _ShapeUses, tests: frozenset[str]) -> str | None:
    """Count distinct callers, including repeated calls from the same body."""
    sites = _outside_sites(uses.calls_for(function), function)
    callers = {site.caller for site in sites}
    if len(callers) != 1:
        return None
    references = _outside_sites(uses.references_for(function), function)
    owners = {site.caller for site in references if site.path not in tests}
    return callers.pop() if owners <= callers else None


@dataclass(frozen=True)
class _SplitTrees:
    before: Mapping[str, FunctionShape]
    after: Mapping[str, FunctionShape]
    uses: _ShapeUses

    @cached_property
    def removed(self) -> Mapping[Hashable, list[FunctionShape]]:
        """Only a definition absent from the new tree can have moved, with its name or its body."""
        found: dict[Hashable, list[FunctionShape]] = defaultdict(list)
        for identity, item in self.before.items():
            if identity not in self.after:
                found[item.name].append(item)
                found[item.tokens].append(item)
        return found

    def previous(self, function: FunctionShape) -> FunctionShape | None:
        """Match surviving definitions first, then moves and renamed bodies."""
        if function.identity in self.before:
            return self.before[function.identity]
        for key in (function.name, function.tokens):
            matches = self.removed.get(key, ())
            if len(matches) == 1:
                return matches[0]
        return None

    def follow(self, commit: str, traces: list[_Trace], result: _History) -> list[_Trace]:
        """Continue through signature edits and judge new declarations at their origin."""
        signatures = {(item.path, item.signature_line): item for item in self.after.values()}
        earlier = []
        for trace in traces:
            target = signatures.get((trace.path, trace.line))
            if target is None:
                result.missing.append(_RefactorUnmeasured(
                    trace.path, commit, ("commit",), f"no declaration at line {trace.line}",
                ))
            elif (prior := self.previous(target)) is not None:
                earlier.append(_Trace(prior.path, prior.signature_line, trace.current, prior.final_name))
            else:
                result.splits.extend(self.extraction(commit, target, trace.current))
        return earlier

    def extraction(self, commit: str, target: FunctionShape, current: str) -> Iterator[_Extraction]:
        """Trace a new helper through other new helpers to the first existing caller."""
        helpers: dict[str, int] = {}
        child = target
        while child.identity not in helpers:
            helpers[child.identity] = child.cc
            owner = _sole_caller(child, self.uses, frozenset())
            if owner is None or owner not in self.after:
                break
            child = self.after[owner]
            before = self.previous(child)
            if before is not None:
                lost = Counter(before.decision_statements) - Counter(child.decision_statements)
                if not lost.keys().isdisjoint(target.decision_statements):
                    yield _Extraction(commit, owner, before.cc, child.cc, helpers, current)
                return


_SPLIT_BATCH_SIZE: Final = 32
_MAX_BATCH_BLOB_BYTES: Final = 2 * 1024 * 1024
_MAX_OTHER_BLOB_BYTES: Final = 64 * 1024
_MAX_BATCH_TOTAL_BYTES: Final = 16 * 1024 * 1024


def _run_ordered_histories[Item](
    items: Sequence[tuple[str, Item]],
    execute: Callable[[Item], _History],
    limit: int,
    result: _History,
) -> None:
    """Run history chunks without head-of-line blocking and merge results in input order."""
    indexed = ((name, (index, item)) for index, (name, item) in enumerate(items))

    def run_indexed(entry: tuple[int, Item]) -> tuple[int, _History]:
        return entry[0], execute(entry[1])

    collected: list[_History | None] = [None] * len(items)
    with Workers.concurrent(indexed, run_indexed, limit=limit, ordered=False) as deliveries:
        for index, part in deliveries:
            collected[index] = part
    for completed in collected:
        if completed is not None:
            result.extend(completed)


@dataclass(frozen=True)
class _SplitPrefetch:
    headers: dict[str, str]
    diffs: dict[tuple[str, str], list[Repository.DiffEntry]]
    blobs: dict[tuple[str, str], bytes]
    oversized: dict[str, set[str]]


@dataclass(frozen=True)
class _SplitReader:
    repository: Repository
    context: AdapterContext
    driver: ShapeDriver
    language: str
    fresh: set[str]

    def indexes(
        self, revision: str, paths: Iterable[str], reasons: dict[str, str], *, calls: bool,
        blobs: Mapping[tuple[str, str], bytes] | None = None,
    ) -> _ShapeIndexes[FunctionShape]:
        """Only production files of the helper's language can supply callers."""
        contents = {}
        for path in paths:
            cached = None if blobs is None else blobs.get((revision, path))
            blob = _base_blob(self.repository, revision, path) if cached is None else cached
            if _blob_kind(self.context, path, blob) == ("production", self.language):
                contents[path] = blob
        files = read_shapes(self.driver, ShapeSources(
            self.context.root, contents, python_import_roots=self.context.config.python_import_roots,
            history="calls" if calls else "definitions",
        ), reasons)
        return _ShapeIndexes(files, tuple(site for index in files.values() for site in index.references))

    def _grep_paths(
        self, revisions: Sequence[str], flags: Sequence[str], paths: set[str], label: str,
    ) -> set[str]:
        if not paths:
            return set()
        matches = self.repository.run(
            ["grep", "--threads=1", "-lz", *flags, *revisions, "--", *sorted(paths)],
            label, expected=(0, 1),
        )
        if matches.output_truncated:
            raise MeasurementUnavailableError(f"incomplete {label}")
        return {row.partition(":")[2] for row in matches.stdout_text.split("\0")} - {""}

    def mentions(self, commit: str, parent: str, names: set[str], paths: set[str]) -> set[str]:
        """Find callers in the new tree and moved definitions in the parent."""
        patterns = list(itertools.chain.from_iterable(("-e", name) for name in sorted(names)))
        return self._grep_paths(
            (commit, parent), ("-F", *patterns), paths, f"GSPLIT callers at {commit}",
        )

    def _production_paths(self, entries: Sequence[Repository.DiffEntry]) -> tuple[set[str], set[str]]:
        discovery = self.context.config.discovery
        new: set[str] = set()
        old: set[str] = set()
        for entry in entries:
            if Source.is_test_path(entry.path, discovery=discovery):
                continue
            if entry.new_mode.startswith("100"):
                new.add(entry.path)
            if entry.old_mode.startswith("100"):
                old.add(entry.path)
        return new, old

    def comparison(
        self, commit: str, parent: str, traces: list[_Trace], *,
        prefetch: _SplitPrefetch | None = None,
    ) -> tuple[set[str], set[str]]:
        entries = None if prefetch is None else prefetch.diffs.get((parent, commit))
        if entries is None:
            entries = self.repository.raw_diff(parent, commit, "shape refactor diff")
        paths = set(map(attrgetter("path"), traces))
        names = set(map(attrgetter("name"), traces))
        new, old = self._production_paths(entries)
        candidates = new - paths
        fallback: set[str] = set()
        if prefetch is None:
            fallback = set(candidates)
        else:
            needles = tuple(name.encode("utf-8", "surrogateescape") for name in names)
            oversized: AbstractSet[str] = prefetch.oversized.get(commit, frozenset())
            for path in candidates:
                new_blob = None if path in oversized else prefetch.blobs.get((commit, path))
                if new_blob is None:
                    fallback.add(path)
                    continue
                old_blob = prefetch.blobs.get((parent, path))
                if Source.path_language(path) != self.language and not (
                    new_blob.startswith(b"#!")
                    or (old_blob is not None and old_blob.startswith(b"#!"))
                ):
                    continue
                if any(needle in new_blob for needle in needles) or (
                    old_blob is not None and any(needle in old_blob for needle in needles)
                ):
                    paths.add(path)
        if fallback:
            direct = {path for path in fallback if Source.path_language(path) == self.language}
            other = self._grep_paths(
                (commit, parent), ("-e", "^#!"), fallback - direct,
                f"GSPLIT shebangs at {commit}",
            )
            paths.update(self.mentions(commit, parent, names, direct | other))
        deleted = old - new
        deleted_direct = {path for path in deleted if Source.path_language(path) == self.language}
        deleted_other = deleted - deleted_direct
        deleted_kept: set[str] = set()
        deleted_fallback: set[str] = set()
        for path in deleted_other:
            blob = None if prefetch is None else prefetch.blobs.get((parent, path))
            if blob is None:
                deleted_fallback.add(path)
            elif blob.startswith(b"#!"):
                deleted_kept.add(path)
        if deleted_fallback:
            deleted_kept.update(self._grep_paths(
                (parent,), ("-e", "^#!"), deleted_fallback, f"GSPLIT shebangs at {parent}",
            ))
        return old & paths | deleted_direct | deleted_kept, paths

    def judge(
        self, commit: str, traces: list[_Trace], result: _History, *,
        prefetch: _SplitPrefetch | None = None,
    ) -> None:
        """Release both source indexes before inspecting another commit."""
        header_text = None if prefetch is None else prefetch.headers.get(commit)
        if header_text is None:
            source = self.repository.run(
                ["cat-file", "commit", commit], f"GSPLIT parent of {commit}",
            )
            header_text = source.stdout_text
        header, separator, _message = header_text.partition("\n\n")
        if not separator:
            raise MeasurementUnavailableError(f"incomplete commit header at {commit}")
        parents = tuple(re.findall(r"^parent (\S+)$", header, re.MULTILINE))
        record = Repository.Commit(commit, parents, "")
        parent = record.parent
        if parent is None:
            return
        old_paths, paths = self.comparison(commit, parent, traces, prefetch=prefetch)
        old_errors: dict[str, str] = {}
        new_errors: dict[str, str] = {}
        blobs = None if prefetch is None else prefetch.blobs
        after = self.indexes(commit, paths, new_errors, calls=True, blobs=blobs)
        before = self.indexes(parent, old_paths, old_errors, calls=False, blobs=blobs)
        result.missing.extend(_unmeasured_records(record, old_errors, new_errors))
        trees = _SplitTrees(
            ChainMap(*_index_definitions(before, list(before)).values()),
            ChainMap(*_index_definitions(after, list(after)).values()),
            _uses(after, None),
        )
        result.trace(self.repository, parent, trees.follow(commit, traces, result))

    def prefetch_chunk(self, chunk: Sequence[tuple[str, list[_Trace]]]) -> _SplitPrefetch:
        """Batch commit headers, tree diffs and bounded candidate blobs for one chunk."""
        commit_objects = self.repository.cat_file_batch(
            [commit for commit, _ in chunk], "GSPLIT parents",
        )
        headers: dict[str, str] = {}
        resolved: list[tuple[str, str, list[_Trace]]] = []
        for commit, traces in chunk:
            item = commit_objects.get(commit)
            if item is None or item[0] != "commit":
                continue
            text = item[1].decode("utf-8", "surrogateescape")
            headers[commit] = text
            header, separator, _message = text.partition("\n\n")
            if not separator:
                continue
            parents = re.findall(r"^parent (\S+)$", header, re.MULTILINE)
            if parents:
                resolved.append((commit, parents[0], traces))
        diffs = self.repository.raw_diffs_batch(
            [(parent, commit) for commit, parent, _ in resolved], "shape refactor diff",
        )
        wanted: dict[tuple[str, str], str] = {}
        direct_requests: list[tuple[str, str, str, str, str, int]] = []
        other_requests: list[tuple[str, str, str, str, str, int]] = []
        candidate_shas: list[str] = []
        for commit, parent, traces in resolved:
            entries = diffs[(parent, commit)]
            by_path = {entry.path: entry for entry in entries}
            trace_paths = set(map(attrgetter("path"), traces))
            new, old = self._production_paths(entries)
            for path in trace_paths:
                entry = by_path.get(path)
                wanted[(commit, path)] = (
                    entry.new_sha
                    if entry is not None and entry.new_mode.startswith("100") and entry.new_sha
                    else f"{commit}:{path}"
                )
                if path in old:
                    wanted[(parent, path)] = (
                        entry.old_sha if entry is not None and entry.old_sha else f"{parent}:{path}"
                    )
            for path in old - new:
                entry = by_path[path]
                if Source.path_language(path) == self.language:
                    wanted[(parent, path)] = entry.old_sha if entry.old_sha else f"{parent}:{path}"
                else:
                    other_requests.append((commit, parent, path, "", entry.old_sha, _MAX_OTHER_BLOB_BYTES))
                    if entry.old_sha:
                        candidate_shas.append(entry.old_sha)
            for path in new - trace_paths:
                entry = by_path[path]
                old_sha = entry.old_sha if entry.old_mode.startswith("100") else ""
                if Source.path_language(path) == self.language:
                    direct_requests.append(
                        (commit, parent, path, entry.new_sha, old_sha, _MAX_BATCH_BLOB_BYTES),
                    )
                else:
                    other_requests.append(
                        (commit, parent, path, entry.new_sha, old_sha, _MAX_OTHER_BLOB_BYTES),
                    )
                if entry.new_sha:
                    candidate_shas.append(entry.new_sha)
                if old_sha:
                    candidate_shas.append(old_sha)
        sizes = self.repository.cat_file_sizes(candidate_shas, "GSPLIT candidate sizes")
        oversized: dict[str, set[str]] = defaultdict(set)
        total_bytes = 0
        counted_shas: set[str] = set()
        for commit, parent, path, new_sha, old_sha, limit in itertools.chain(
            direct_requests, other_requests,
        ):
            required = tuple(sha for sha in (new_sha, old_sha) if sha)
            infos = [sizes.get(sha) for sha in required]
            if not required or any(
                info is None or info[0] != "blob" or info[1] > limit
                for info in infos
            ):
                oversized[commit].add(path)
                continue
            added_bytes = sum(
                info[1] for sha, info in zip(required, infos, strict=True)
                if info is not None and sha not in counted_shas
            )
            if total_bytes + added_bytes > _MAX_BATCH_TOTAL_BYTES:
                oversized[commit].add(path)
                continue
            total_bytes += added_bytes
            counted_shas.update(required)
            if new_sha:
                wanted[(commit, path)] = new_sha
            if old_sha:
                wanted[(parent, path)] = old_sha
        fetched = self.repository.cat_file_batch(list(wanted.values()), "GSPLIT blobs")
        blobs: dict[tuple[str, str], bytes] = {}
        for key, spec in wanted.items():
            item = fetched.get(spec)
            if item is not None and item[0] == "blob":
                blobs[key] = item[1]
        return _SplitPrefetch(headers, diffs, blobs, oversized)

    def batch(self, batch: list[tuple[str, list[_Trace]]]) -> _History:
        result = _History()
        active: list[tuple[str, list[_Trace]]] = []
        for commit, traces in batch:
            if self.context.preflight and commit not in self.fresh:
                result.outside += len(traces)
            else:
                active.append((commit, traces))
        for offset in range(0, len(active), _SPLIT_BATCH_SIZE):
            chunk = active[offset:offset + _SPLIT_BATCH_SIZE]
            try:
                prefetch: _SplitPrefetch | None = self.prefetch_chunk(chunk) if len(chunk) > 1 else None
            except GateError as error:
                for commit, traces in chunk:
                    reasons = dict.fromkeys(map(attrgetter("path"), traces), str(error))
                    result.missing.extend(_unmeasured_records(Repository.Commit(commit, (), ""), {}, reasons))
                continue
            for commit, traces in chunk:
                try:
                    self.judge(commit, traces, result, prefetch=prefetch)
                except GateError as error:
                    reasons = dict.fromkeys(map(attrgetter("path"), traces), str(error))
                    result.missing.extend(_unmeasured_records(Repository.Commit(commit, (), ""), {}, reasons))
        return result

    def trace_files(self, request: tuple[str, list[_Trace]]) -> _History:
        """Trace one chunk of declaration lines at a revision."""
        revision, traces = request
        history = _History()
        history.trace(self.repository, revision, traces)
        return history

    def history(self, head: str, traces: list[_Trace]) -> _History:
        result = _History()
        by_path: dict[str, list[_Trace]] = defaultdict(list)
        for trace in traces:
            by_path[trace.path].append(trace)
        groups = list(by_path.items())
        workers = min(Workers.default(), len(groups))
        if workers <= 1:
            result.extend(self.trace_files((head, traces)))
        else:
            chunk_size = max(1, (len(groups) + workers * 4 - 1) // (workers * 4))
            chunks = [
                (
                    groups[offset][0],
                    (
                        head,
                        [trace for _, group in groups[offset:offset + chunk_size] for trace in group],
                    ),
                )
                for offset in range(0, len(groups), chunk_size)
            ]
            _run_ordered_histories(chunks, self.trace_files, workers, result)
        while result.origins:
            pending = list(result.origins.items())
            result.origins.clear()
            workers = min(Workers.default(), len(pending))
            if workers == 1:
                result.extend(self.batch(pending))
            else:
                chunk_size = max(
                    1, min(_SPLIT_BATCH_SIZE, (len(pending) + workers * 4 - 1) // (workers * 4)),
                )
                jobs = [
                    (pending[offset][0], pending[offset:offset + chunk_size])
                    for offset in range(0, len(pending), chunk_size)
                ]
                _run_ordered_histories(jobs, self.batch, workers, result)
        return result


@dataclass
class _Standing:
    functions: dict[str, FunctionShape]
    callers: dict[str, str]
    fresh: set[str]

    @classmethod
    def read(cls, shape: _ShapeInput, fresh: set[str]) -> _Standing:
        functions = {item.identity: item for item in shape.functions}
        callers = {
            item.identity: caller for item in shape.functions
            if (caller := _sole_caller(item, shape.uses, shape.test_paths)) is not None
            and caller in functions
        }
        return cls(functions, callers, fresh)

    def candidates(self, shape: _ShapeInput) -> list[_Trace]:
        return [
            _Trace(item.path, item.signature_line, item.identity, item.final_name)
            for item in shape.functions if item.identity in self.callers
            and shape.judges((item.identity, self.callers[item.identity]))
        ]

    def committed(
        self, traces: list[_Trace], dirty: set[str], indexes: _ShapeIndexes[FunctionShape],
    ) -> list[_Trace]:
        """Locate surviving declarations in HEAD before asking Git for their origins."""
        lines = {
            item.identity: item.signature_line for index in indexes.values() for item in index.functions
        }
        return [
            replace(trace, line=lines.get(trace.current, trace.line))
            for trace in traces if trace.path not in dirty or trace.current in lines
        ]

    def groups(self, history: _History) -> Iterator[tuple[list[_Extraction], list[FunctionShape]]]:
        """Group the surviving parts of each extraction by their present caller."""
        groups: dict[tuple[str, str, str], list[_Extraction]] = defaultdict(list)
        chains: dict[tuple[str, str, str], dict[str, FunctionShape]] = defaultdict(dict)
        for split in history.splits:
            identity = split.standing
            chain = {}
            for _name in split.helpers:
                if identity not in self.callers:
                    break
                chain[identity] = self.functions[identity]
                identity = self.callers[identity]
            else:
                key = split.commit, split.caller, identity
                groups[key].append(split)
                chains[key].update(chain)
        for key, group in groups.items():
            members = [self.functions[key[2]], *sorted(chains[key].values(), key=attrgetter("identity"))]
            yield group, members

    def finding(
        self, group: list[_Extraction], members: list[FunctionShape], passing: set[str],
    ) -> Finding | None:
        first = group[0]
        helpers: dict[str, int] = {}
        for item in group:
            helpers.update(item.helpers)
        total = first.after + sum(helpers.values())
        today = 0
        locations = []
        identities = []
        for member in members:
            today += member.cc
            locations.append(_location(member))
            identities.append(member.identity)
        if self.functions.get(first.caller, members[0]) is not members[0]:
            return None
        if first.commit in self.fresh:
            fails = total >= first.before
        else:
            fails = min(today, total) > first.before
        if not fails:
            return None
        passing.difference_update(identities[1:])
        subject = (
            f"GSPLIT commit {first.commit}: function {first.caller} total complexity "
            f"{first.before} -> {total}; helpers {', '.join(sorted(helpers))}; "
            "simplify the split and add new branches in a separate commit"
        )
        measurement: JsonObject = {
            RULE_FIELD: _SPLIT_RULE, "commit": first.commit, "function": first.caller,
            "helpers": sorted(helpers), "current_helpers": identities[1:],
            "total_before": first.before, "total_after": total, "current_total": today,
        }
        return Finding(
            subject, 1, _span(members[0]), measurement, tuple(locations),
            rule=f"{ADAPTER.name}/{_SPLIT_RULE}",
        )


def _judge_extractions(
    standing: _Standing, history: _History, shape: _ShapeInput, findings: list[Finding],
) -> int:
    """Count distinct helpers that pass both rules and group findings by extraction."""
    passing = {trace.current for trace in standing.candidates(shape)}
    for item in _cpf_findings(shape):
        findings.append(item)
        assert item.measurement is not None
        passing.discard(str(item.measurement[HELPER_FIELD]))
    for group, members in standing.groups(history):
        if (finding := standing.finding(group, members, passing)) is not None:
            findings.append(finding)
    return len(passing)


def _splits(
    context: AdapterContext, shapes: list[_ShapeInput], head: str, commits: list[Repository.Commit],
    report: _RefactorReport,
) -> _RefactorReport:
    findings = list(report.findings)
    missing = list(report.unmeasured)
    counts: dict[str, int] = {}
    outside = 0
    repository = Repository(context.root)
    fresh = set(map(attrgetter("sha"), commits))
    driver = _shape_driver(context.language_drivers)
    for shape in shapes:
        standing = _Standing.read(shape, fresh)
        reader = _SplitReader(repository, context, driver(shape.language), shape.language, fresh)
        traces = standing.candidates(shape)
        outside += len(standing.callers) - len(traces)
        if report.dirty:
            dirty = _dirty_paths(repository, head)
            source = BaseSources(context.root, head)
            reasons: dict[str, str] = {}
            previous = reader.indexes(
                head, dirty & set(shape.paths) & source.regular_paths, reasons, calls=False,
            )
            missing.extend(_unmeasured_records(Repository.Commit(head, (), ""), {}, reasons))
            traces = standing.committed(traces, dirty, previous)
        history = reader.history(head, traces)
        missing.extend(history.missing)
        outside += history.outside
        counts[shape.language] = _judge_extractions(standing, history, shape, findings)
    return replace(
        report, findings=tuple(findings), unmeasured=tuple(missing), counts=counts, outside=outside,
    )


RULES: tuple[Callable[[_ShapeInput], list[Finding]], ...] = (
    _ptw_findings, _scc_findings, _rfb_findings,
)


def _findings(shape: _ShapeInput) -> list[Finding]:
    """One finding per violation of any rule, in subject order."""
    findings = [finding for rule in RULES for finding in rule(shape)]
    findings.sort(key=lambda item: item.subject)
    return findings


def _run_shape(context: AdapterContext) -> CheckResult:
    """Measure selected definitions and evaluate function structure against the judged base and callers."""
    run = CheckRun(context.check, context.prefix)
    spec = context.check.spec
    assert isinstance(spec, _ShapeSpec)
    try:
        limit = crap.DEFAULT_CRAP_THRESHOLD
        base = context.base_override.for_scope(context.root, DEFAULT_BASE)
        CheckDeadline.mark("shape analysis")
        driver_for = _shape_driver(context.language_drivers)
        shapes = _shape_inputs(context, limit, base, driver_for=driver_for)
        repository = Repository(context.root)
        committed = repository.commits(base.commit, "HEAD", "shape refactor commits")
        head = repository.run(
            ["rev-parse", "--verify", "HEAD^{commit}"], "shape refactor HEAD",
        ).stdout_text.strip()
        if not _needed_commits(committed):
            dirty = not repository.worktree_clean(head, "shape refactor working tree")
            refactor = _RefactorReport(dirty=dirty, active=dirty)
        else:
            dirty = bool(_dirty_paths(repository, head))
            env = _build_refactor_env(context, repository, driver_for)
            state = _head_state(env, shapes)
            _record_missing_readers(context, env.readers, state)
            if dirty:
                _adjust_head_state(env, state, head)
            findings, unmeasured, rows = _judge_commits(env, committed, head, state)
            refactor = _RefactorReport(
                findings=tuple(findings), unmeasured=tuple(unmeasured), rows=tuple(rows),
                dirty=dirty, active=True,
            )
        refactor = _splits(context, shapes, head, committed, refactor)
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
    _record_shape_gaps(result, shapes, refactor)
    _withhold_pass(result, refactor)
    return result


def _withhold_pass(result: CheckResult, report: _RefactorReport) -> None:
    """Report a clean result as unsupported when a judged commit could not be measured."""
    if report.unmeasured and result.outcome == CheckOutcome.PASS:
        result.outcome = "unsupported"
        result.execution = "not_run"
        result.satisfied = False
        result.reason = "; ".join(
            f"{item.path}: not measured ({item.reason})" for item in report.unmeasured
        )


_WORKING_TREE_REASON = "working tree changes have no commit subject"
_OUTSIDE_REASON = "GSPLIT in a preflight judges only the splits that the change makes"


def _refactor_fields(report: _RefactorReport) -> Measurement:
    """Expose the refactor range rows, unmeasured files and dirty-tree note."""
    fields: dict[str, MeasurementValue] = {"split_helpers": report.counts}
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
        (_OUTSIDE_REASON, refactor.outside, "split_helpers"),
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
    return call_measurement(measurement, sites)


def call_measurement(measurement: Measurement, sites: Iterable[CallSite]) -> Measurement:
    """Include the positions of calls whose targets the reader could not resolve."""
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
    location_coverage="complete",
    runs_suite=False,
    judges_tests=False,
    judges_non_code=False,
    measures="tree",
    affected_by_change=True,
    compares=(
        "CPF compares a caller's complexity with the base, and RC compares each refactor commit "
        "with its parent. GSPLIT compares extractions against their original caller"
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
        spread_rules={
            "max_chain": "shape/CPF",
            "clone_min_tokens": "shape/CPF",
            "clone_similarity": "shape/CPF",
        },
    ),
    layer=Layer.SHAPE,
    schedule_priority=1,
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
        limits=(
            'CPF skips helpers with a direct test or more than one production call site.',
            'An outside value reference can introduce an unseen caller, so CPF, PTW-SU and '
            'SCC cannot establish a single call site.',
            'Calls and test references are matched by name within one language.',
            'Test files contribute no candidate definitions or production calls.',
            'SCC reports only the deepest path from a branching chain head.',
            'RFB compares normalised body tokens and skips pairs where one function '
            'contains the other. It cannot establish semantic equivalence.',
            'GSPLIT tracks surviving single-caller helpers. Preflight looks only for '
            'splits made by the change.',
            'RC compares only labelled refactor commits with their first parent. '
            'Uncommitted changes have no subject and are outside this comparison.',
            'A program or production file whose host, text or language has no readable '
            'complexity measurement is reported as not measured and is never counted as zero.',
            'Code moved from a place the gate cannot read counts as new code.',
            'Programs in test strings count as test code.',
            'Shell has no suite runner, so direct shell tests come only from test-flagged '
            'shell files.',
        ),
    ),
    rules=(
        *CatalogRule.catalog(
            ("python", "lisp", "bash"), _SPLIT_RULE,
            compares="the caller plus new helpers against the original caller before the split",
        ),
        *CatalogRule.catalog(
            ("python", "lisp", "bash"), "CPF",
            compares="an added helper's caller above the limit in the base and at or below it now",
        ),
        *CatalogRule.catalog(("python", "lisp", "bash"), "PTW-SU", "SCC", "RFB"),
        *CatalogRule.catalog(
            ("python", "lisp", "bash"), _REFACTOR_RULE,
            compares="each refactor commit's production complexity with its first parent",
            comparison_only=True,
        ),
    ),
)
