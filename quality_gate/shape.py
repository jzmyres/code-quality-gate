"""Function-shape checks: uncalled functions, CRAP-payoff fragmentation,
pass-through wrappers, single-caller chains and shattered duplicates.

One parse of the selected production files feeds five structural rules.  A
finding is a violation of the rule's predicate, reported as value 1 against
threshold 0, so any finding fails the check: there is no baseline key and no
suppression.  A missing or invalid input is a configuration error, never a
skipped rule.

The duplicate-fragment rule tops out at 49 tokens, just below the
clone detector's 50-token minimum.
"""
from __future__ import annotations

import itertools
import re
import time
from collections import defaultdict
from collections.abc import Callable, Container, Iterable, Iterator, Mapping
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Final, Protocol

from . import policy
from .guidance import AdapterGuidance
from .adapter_core import (
    AdapterContext, AdapterDescriptor, LanguageRegistry, ProfileRule, optional_driver, catalog_rules,
)
from .files import (
    GitInspectionError,
    DiffBase,
    MeasurementUnavailableError,
    blob_language,
    compare_hidden_paths,
    diff_base,
    git,
    live_diff_paths,
    matching_rules,
    partition_languages,
    select_files,
    split_nul,
    untracked_files,
)
from .gate_result import (
    ADDED_FIELD,
    NAME_FIELD,
    CheckResult,
    Measurement,
    RatchetRecord,
    configuration_error,
    finish_ratchet,
    not_measured,
)
from .languages import (
    NAMESPACE_BOTH,
    NAMESPACE_FUNCTION,
    NAMESPACE_MODULE,
    CallSite,
    FileIndex,
    FunctionShape,
    ShapeDriver,
    ShapeIndexes,
    ShapeSources,
    namespace_reaches,
    shape_test_paths,
)
from .languages import driver_lookup, registered_languages
from .policy import (
    RULE_FIELD,
    DEFAULT_PYTHON_IMPORT_ROOTS,
    Config,
    ConfigError,
    GateError,
    IntegerBounds,
    NumberBounds,
    ParsedSpec,
    RawTable,
    integer,
    optional_string,
    policy_number,
    string,
)
from .ratchet import Finding, Location
from .runner import mark_step, temporary_directory

METRIC_VERSION = "python-shape/1"
CHANGED_SCOPE = "changed"
TREE_SCOPE = "tree"
SCOPES = (CHANGED_SCOPE, TREE_SCOPE)
DEFAULT_MAX_CHAIN = 6
DEFAULT_CLONE_MIN_TOKENS = 30
DEFAULT_CLONE_SIMILARITY = 0.95
CLONE_MAX_TOKENS = 49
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
MAX_TOKENS_FIELD: Final = "max_tokens"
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
    scope: str
    base: str
    max_chain: int
    clone_min_tokens: int
    clone_similarity: float
    crap_check: str


def _parse_spec(
    raw: RawTable, root: Path, path: Path, full_key: str
) -> ParsedSpec:
    """Validate the comparison scope, complexity prerequisite and structural cutoffs."""
    scope = optional_string(raw, "scope", CHANGED_SCOPE, path, full_key)
    if scope not in SCOPES:
        raise ConfigError(
            f"{path}: {full_key}.scope: expected one of changed, tree; "
            f"got {scope!r}"
        )
    similarity = policy_number(
        raw,
        "clone_similarity",
        path,
        f"{full_key}.clone_similarity",
        bounds=NumberBounds(default=DEFAULT_CLONE_SIMILARITY, minimum=0.5),
    )
    if similarity > 1.0:
        raise ConfigError(
            f"{path}: {full_key}.clone_similarity: expected a finite number "
            f"in [0.5, 1.0], got {similarity:g}"
        )
    spec = _ShapeSpec(
        scope,
        string(raw, "base", path, f"{full_key}.base"),
        integer(
            raw,
            "max_chain",
            path,
            f"{full_key}.max_chain",
            bounds=IntegerBounds(default=DEFAULT_MAX_CHAIN, minimum=1),
        ),
        integer(
            raw,
            "clone_min_tokens",
            path,
            f"{full_key}.clone_min_tokens",
            bounds=IntegerBounds(default=DEFAULT_CLONE_MIN_TOKENS, minimum=20, maximum=CLONE_MAX_TOKENS),
        ),
        similarity,
        string(raw, "crap_check", path, f"{full_key}.crap_check"),
    )
    return ParsedSpec(spec, METRIC_VERSION, ("duplication",), threshold=0, diff_reference=spec.base)


@dataclass(frozen=True)
class Diff:
    """What the diff adds: its paths, its added lines and its new files."""

    paths: frozenset[str]
    added: dict[str, frozenset[int]]
    whole: frozenset[str]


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
    candidates: tuple[FunctionShape, ...]
    orphans: tuple[FunctionShape, ...]
    uses: _ShapeUses
    spec: _ShapeSpec
    limit: float
    paths: tuple[str, ...] = ()
    unresolved_calls: tuple[CallSite, ...] = ()
    production_functions: tuple[FunctionShape, ...] = ()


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


def _base_blob(root: Path, base: str, path: str) -> bytes:
    try:
        return git(root, ["show", f"{base}:{path}"], "git show")
    except GitInspectionError as error:
        raise GateError(f"python-shape: base content for {path}: {error}") from error


def _live_added_lines(root: Path, base: str, path: str, source_bytes: bytes) -> set[int]:
    previous = _base_blob(root, base, path)
    with temporary_directory(prefix="qg-live-diff-") as directory:
        before, after = Path(directory) / "before", Path(directory) / "after"
        before.write_bytes(previous)
        after.write_bytes(source_bytes)
        patch = git(
            root,
            ["diff", "--no-index", "--unified=0", "--no-color", "--no-ext-diff", "--",
             str(before), str(after)],
            "shape live diff", success=(0, 1),
        )
    return {
        number for line in patch.decode("utf-8", "surrogateescape").split("\n")
        if line.startswith("@@") for number in _added_lines(line)
    }


def _overlay_live_diff(
    root: Path, base: str, paths: set[str], added: dict[str, set[int]],
) -> set[str]:
    new_live_paths = set()
    for path, live in compare_hidden_paths(root, base, "shape live diff").items():
        paths.discard(path)
        added.pop(path, None)
        if live.changed and live.content is not None:
            paths.add(path)
            if live.base_mode in (None, "160000"):
                new_live_paths.add(path)
            else:
                added[path] = _live_added_lines(root, base, path, live.content)
    return new_live_paths


def diff_lines(root: Path, base: str) -> Diff:
    """The added line numbers of every changed path, and new whole files."""
    raw = git(
        root,
        [
            "-c", "core.quotePath=false",
            "diff", "--unified=0", "--no-color", "--no-ext-diff",
            "--src-prefix=a/", "--dst-prefix=b/", "--diff-filter=ACMRTUXB",
            base, "--",
        ],
        "shape diff",
    )
    paths, added = _hunks(raw)
    new_live_paths = _overlay_live_diff(root, base, paths, added)
    untracked = frozenset(untracked_files(root, "shape untracked-file selection"))
    changed_paths = frozenset(paths) | untracked
    return Diff(
        changed_paths,
        {name: frozenset(lines) for name, lines in added.items()},
        untracked | new_live_paths,
    )


class BaseSources:
    """Git tree entries and their parsed indexes, loaded on demand."""

    def __init__(self, root: Path, base: str) -> None:
        self.root = root
        self.base = base
        entries = split_nul(git(
            root, ["ls-tree", "-r", "-z", base, "--"], "shape base tree",
        ))
        self.paths: set[str] = set()
        self.regular_paths: set[str] = set()
        for entry in entries:
            metadata, _, path = entry.partition("\t")
            self.paths.add(path)
            if metadata.startswith("100"):
                self.regular_paths.add(path)

    def blob(self, relative: str) -> bytes:
        """Read a file from the pinned base tree without using working-tree contents."""
        return _base_blob(self.root, self.base, relative)


def _base_caller_paths(
    sources: BaseSources, spec: _ShapeSpec, selected: dict[str, str], diff: Diff,
) -> set[str]:
    paths = selected.keys() & diff.paths
    if spec.scope == CHANGED_SCOPE:
        paths.update(live_diff_paths(
            sources.root, sources.base, "shape base caller selection", include_deleted=True,
        ))
    return paths


def _base_inputs(sources: BaseSources, paths: set[str]) -> dict[str, dict[str, bytes]]:
    groups: dict[str, dict[str, bytes]] = {}
    for path in sorted(paths & sources.regular_paths):
        content = sources.blob(path)
        if (language := blob_language(path, content)) is not None:
            groups.setdefault(language, {})[path] = content
    return groups


def index_definitions(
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


class _Scoped(Protocol):
    @property
    def scope(self) -> str:
        ...


class _SourceSpan(Protocol):
    @property
    def path(self) -> str:
        ...

    @property
    def start_line(self) -> int:
        ...

    @property
    def end_line(self) -> int:
        ...


def touched(
    spec: _Scoped, diff: Diff, function: _SourceSpan,
) -> bool:
    """A tree run evaluates every function; a changed run the ones it touches."""
    if spec.scope == "tree" or function.path in diff.whole:
        return True
    return any(
        function.start_line <= line <= function.end_line
        for line in diff.added.get(function.path, frozenset())
    )


def changed_functions[Function: FunctionShape](
    indexes: Mapping[str, FileIndex[Function]],
    before: dict[str, dict[str, FunctionShape]],
) -> tuple[Function, ...]:
    """The definitions that are new or differ from the base tree's.

    A definition is compared with the base revision's definition of the same
    qualified name by its reader's structural representation, so a moved function is unchanged while a
    decorator, a removed line or a renamed definition changes it.
    """
    changed: list[Function] = []
    for relative, index in indexes.items():
        previous = before.get(relative, {})
        try:
            changed.extend(
                function for function in index.functions
                if function.identity not in previous
                or previous[function.identity].definition != function.definition
            )
        except RecursionError as error:
            raise GateError(f"cannot compare definitions in {relative}: {error}") from error
    return tuple(changed)


def _tree_selection(
    indexes: dict[str, FileIndex[FunctionShape]], diff: Diff,
) -> tuple[tuple[FunctionShape, ...], tuple[FunctionShape, ...]]:
    """Every measured function, and the definitions the diff adds."""
    functions = _selected_functions(indexes, lambda function: True)
    added = _selected_functions(
        indexes,
        lambda function: function.path in diff.whole or bool(
            {function.start_line, function.signature_line}
            & diff.added.get(function.path, frozenset())
        ),
    )
    return functions, added


def _added_functions(
    functions: tuple[FunctionShape, ...],
    before: dict[str, dict[str, FunctionShape]],
) -> tuple[FunctionShape, ...]:
    """The functions whose qualified name is absent from the base tree."""
    return tuple(
        function for function in functions
        if function.identity not in before.get(function.path, {})
    )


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


def _is_test_reference(site: CallSite, test_paths: set[str]) -> bool:
    return site.path in test_paths and (
        namespace_reaches(site.namespace, NAMESPACE_FUNCTION)
        or namespace_reaches(site.namespace, NAMESPACE_MODULE)
    )


def _uses[Function: FunctionShape](indexes: ShapeIndexes[Function], names: set[str] | None) -> _ShapeUses:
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


def scoped_paths(production: list[str], spec: _Scoped, diff: Diff) -> list[str]:
    """Select production definitions from the configured tree or changed-path scope."""
    if spec.scope == "tree":
        return production
    return [path for path in production if path in diff.paths]


def _orphan_candidates(
    index: FileIndex[FunctionShape], evidence: _ShapeReferences,
) -> list[FunctionShape]:
    return [
        function for function in index.functions
        if function.final_name in evidence.prior
        and _has_no_use(function, evidence.current)
    ]


def _orphaned_functions(
    candidates: dict[str, list[FunctionShape]], previous: dict[str, FileIndex[FunctionShape]],
    prior_uses: dict[str, tuple[CallSite, ...]],
) -> tuple[FunctionShape, ...]:
    orphans = []
    for path, functions in candidates.items():
        definitions = index_definitions(previous, [path])[path]
        for function in functions:
            before = definitions.get(function.identity)
            if before is not None and any(_outside_sites(prior_uses.get(before.final_name, ()), before)):
                orphans.append(function)
    return tuple(orphans)


def _shape_functions(
    spec: _ShapeSpec, diff: Diff, indexes: dict[str, FileIndex[FunctionShape]],
    before: dict[str, dict[str, FunctionShape]],
) -> tuple[tuple[FunctionShape, ...], tuple[FunctionShape, ...], tuple[FunctionShape, ...]]:
    if spec.scope == "tree":
        functions, added = _tree_selection(indexes, diff)
        return functions, added, functions
    functions = changed_functions(indexes, before)
    added = _added_functions(functions, before)
    return functions, added, added


@dataclass(frozen=True)
class _ShapeReader:
    driver: ShapeDriver
    suites: frozenset[str]
    python_import_roots: tuple[str, ...] = DEFAULT_PYTHON_IMPORT_ROOTS

    def read(self, root: Path, sources: Mapping[str, bytes | None]) -> ShapeIndexes[FunctionShape]:
        request = ShapeSources(
            root, sources, suites=self.suites, python_import_roots=self.python_import_roots,
        )
        files = self.driver(request) if sources else {}
        references = (
            files.references if isinstance(files, ShapeIndexes)
            else tuple(site for index in files.values() for site in index.references)
        )
        return ShapeIndexes(files, references)


@dataclass(frozen=True, kw_only=True)
class _ShapeCorpus:
    production: list[str]
    inputs: set[str]
    current: ShapeIndexes[FunctionShape]
    historical: ShapeIndexes[FunctionShape]
    sources: _ShapeReader
    language: str


@dataclass(frozen=True, kw_only=True)
class _ShapeReferences:
    prior: dict[str, tuple[CallSite, ...]]
    current: _ShapeUses


@dataclass(frozen=True, kw_only=True)
class _ShapeTrees:
    indexes: dict[str, FileIndex[FunctionShape]]
    previous: dict[str, FileIndex[FunctionShape]]


@dataclass(frozen=True, kw_only=True)
class _ShapeBaseline:
    diff: Diff
    base: BaseSources
    config: Config


def _shape_input(
    spec: _ShapeSpec,
    limit: float,
    *,
    corpus: _ShapeCorpus,
    baseline: _ShapeBaseline,
) -> _ShapeInput:
    """Build the current and historical indexes shared by the rules."""
    diff = baseline.diff
    scoped = scoped_paths([path for path in corpus.production if path in corpus.inputs], spec, diff)
    previous = corpus.historical
    prior = _prior_uses(previous, spec)
    indexes = corpus.current
    selected = {path: indexes[path] for path in scoped if not indexes[path].is_test}
    base_functions = index_definitions(previous, sorted(diff.paths.intersection(scoped)))
    functions, added, candidates = _shape_functions(spec, diff, selected, base_functions)
    names = {function.final_name for function in candidates} | prior.keys()
    current = _uses(indexes, names)
    orphans = _shape_orphans(
                  baseline,
                  corpus,
                  reference_evidence=_ShapeReferences(prior=prior, current=current),
                  indexes_by_tree=_ShapeTrees(indexes=indexes, previous=previous))
    unresolved = _unresolved_sites(indexes)
    return _ShapeInput(functions, _base_complexities(base_functions), added, candidates,
                      orphans, current, spec, limit, tuple(scoped), unresolved,
                      _selected_functions(selected, lambda item: True))


def _unresolved_sites(indexes: ShapeIndexes[FunctionShape]) -> tuple[CallSite, ...]:
    sites = itertools.chain.from_iterable(index.calls for index in indexes.values())
    return tuple(site for site in sites if site.unresolved)


def _prior_uses(
    previous: ShapeIndexes[FunctionShape], spec: _ShapeSpec,
) -> dict[str, tuple[CallSite, ...]]:
    if spec.scope != CHANGED_SCOPE:
        return {}
    prior = _uses(previous, None)
    return {
        name: prior.calls.get(name, ()) + prior.references.get(name, ())
        for name in prior.calls.keys() | prior.references.keys()
    }


def _shape_orphans(
    baseline: _ShapeBaseline,
    corpus: _ShapeCorpus,
    *,
    reference_evidence: _ShapeReferences,
    indexes_by_tree: _ShapeTrees,
) -> tuple[FunctionShape, ...]:
    prior = reference_evidence.prior
    previous = indexes_by_tree.previous
    if not prior:
        return ()
    base = baseline.base
    readable = base.regular_paths | previous.keys()
    historical_paths = indexes_by_tree.indexes.keys() & corpus.production & readable
    candidates = {}
    for path in sorted(historical_paths):
        index = indexes_by_tree.indexes[path]
        if not index.is_test and (matches := _orphan_candidates(index, reference_evidence)):
            candidates[path] = matches
    unread = _base_inputs(base, candidates.keys() - previous.keys())
    previous.update(corpus.sources.read(base.root, unread.get(corpus.language, {})))
    return _orphaned_functions(candidates, previous, prior)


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


def _string_references(
    targets: Mapping[str, FileIndex[FunctionShape]],
    corpus: Mapping[str, FileIndex[FunctionShape]],
) -> Iterator[CallSite]:
    """Resolve literal text from any reader against this language's definitions."""
    names = _string_targets(targets)
    punctuated = _punctuated_names(names)
    for path, index in _production_indexes(corpus):
        for value, line in index.strings:
            matches = _literal_targets(value, names, punctuated)
            for identity, name in sorted(matches.items()):
                yield CallSite(name, name, path, line, None, definition=identity,
                               namespace=NAMESPACE_BOTH)


def _with_string_references(
    indexes: ShapeIndexes[FunctionShape],
    corpus: Mapping[str, ShapeIndexes[FunctionShape]],
    *, fallback: Mapping[str, FileIndex[FunctionShape]] | None = None,
) -> ShapeIndexes[FunctionShape]:
    targets = indexes if fallback is None else {**fallback, **indexes}
    files = dict(itertools.chain.from_iterable(group.items() for group in corpus.values()))
    return ShapeIndexes(indexes, indexes.references + tuple(_string_references(targets, files)))


def _current_paths(kinds: Mapping[str, str], readable: Container[str | None]) -> dict[str, list[str]]:
    return {
        language: paths
        for language, paths in partition_languages(kinds).items()
        if language is not None and language in readable
    }


def current_shape_indexes(
    context: AdapterContext,
) -> Iterator[tuple[set[str], ShapeIndexes[FunctionShape]]]:
    """Read the selected languages across the current source and test corpus."""
    selected_paths, _ = select_files(
        context.config, context.check, context.files, context.classes, context.language_drivers,
    )
    selected = set(selected_paths)
    kinds = registered_languages(context, context.inventory_files)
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
    suites = shape_test_paths(context)
    roots = context.config.python_import_roots
    return {language: _ShapeReader(driver, suites, roots) for language, driver in drivers.items()}


def _read_shape_revision(
    root: Path, readers: Mapping[str, _ShapeReader],
    sources: Mapping[str, Mapping[str, bytes | None]],
) -> dict[str, ShapeIndexes[FunctionShape]]:
    return {language: reader.read(root, sources.get(language, {})) for language, reader in readers.items()}


def _read_current_shape(
    root: Path, readers: Mapping[str, _ShapeReader], paths: Mapping[str, list[str]],
) -> dict[str, ShapeIndexes[FunctionShape]]:
    sources = {language: dict.fromkeys(files) for language, files in paths.items()}
    return _read_shape_revision(root, readers, sources)


def _include_historical_paths(
    context: AdapterContext, historical: Mapping[str, Mapping[str, bytes]],
) -> AdapterContext:
    """Apply the same inventory rules to sources that only exist in the base."""
    paths = set(itertools.chain.from_iterable(historical.values()))
    added = sorted(paths.difference(context.inventory_files))
    classes = dict(context.classes)
    for path in added:
        rules = matching_rules(path, context.config.rules)
        if len(rules) == 1:
            classes[path] = rules[0][1].class_name
    return replace(context, inventory_files=[*context.inventory_files, *added], classes=classes)


def _shape_inputs(
    context: AdapterContext,
    spec: _ShapeSpec,
    limit: float,
    base: DiffBase,
    *,
    driver_for: Callable[[str], ShapeDriver],
) -> list[_ShapeInput]:
    diff = diff_lines(context.root, base.commit)
    selected, _ = select_files(
        context.config, context.check, context.inventory_files, context.classes,
        context.language_drivers,
    )
    kinds = registered_languages(context, context.inventory_files)
    selected_kinds = registered_languages(context, selected)
    sources = BaseSources(context.root, base.commit)
    before_paths = _base_caller_paths(sources, spec, selected_kinds, diff)
    historical = _base_inputs(sources, before_paths)
    drivers = _shape_drivers({*kinds.values(), *historical}, driver_for)
    selected_paths = _current_paths(selected_kinds, drivers)
    active = selected_paths.keys() or historical.keys() & drivers.keys()
    if not active:
        return []
    readers = _shape_readers(_include_historical_paths(context, historical), drivers)
    current = _read_current_shape(context.root, readers, _current_paths(kinds, readers))
    previous = _read_shape_revision(context.root, readers, historical)
    return [
        _shape_input(
            spec, limit,
            corpus=_ShapeCorpus(
                production=selected_paths.get(language, []),
                inputs=set(context.files),
                current=_with_string_references(current[language], current),
                historical=_with_string_references(
                    previous[language], previous, fallback=current[language],
                ),
                sources=readers[language],
                language=language,
            ),
            baseline=_ShapeBaseline(diff=diff, base=sources, config=context.config),
        )
        for language in sorted(active)
    ]


def _crap_limit(config: Config, spec: _ShapeSpec) -> float:
    expected = "expected the id of a crap check"
    check = config.checks.get(spec.crap_check)
    if check is None:
        known = ", ".join(config.checks) or "none"
        raise GateError(
            f"crap_check {spec.crap_check!r}: {expected}, got an unknown check; known checks: {known}"
        )
    descriptor = check.descriptor
    if descriptor is None or not descriptor.coverage_scored_functions or check.threshold is None:
        raise GateError(
            f"crap_check {spec.crap_check!r}: {expected}, "
            f"got {policy.check_adapter_label(check)} check {check.id!r}"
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
    if not namespace_reaches(site.namespace, function.namespace):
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


def _test_consumers[Function: FunctionShape](
    indexes: ShapeIndexes[Function], paths: set[str],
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
    indexes: ShapeIndexes[FunctionShape], production: dict[str, FileIndex[FunctionShape]],
) -> _ShapeUses:
    tests = indexes.keys() - production.keys()
    references = tuple(site for site in indexes.references if site.path not in tests)
    return _uses(ShapeIndexes(production, references), None)


def _caller_sets(
    function: FunctionShape, uses: _ShapeUses, known: Container[str],
) -> tuple[frozenset[str], ...]:
    """Return the enclosing production identities of each outside use of a definition."""
    sites = itertools.chain(_outside_sites(uses.calls.get(function.final_name, ()), function),
                  _outside_sites(uses.references.get(function.final_name, ()), function))
    caller_sets = []
    for site in sites:
        owners = site.enclosing if site.enclosing is not None else ((site.caller,) if site.caller else ())
        caller_sets.append(frozenset(owner for owner in owners if owner in known))
    return tuple(caller_sets)


def _reached_step(
    reached: set[str], caller_sets: Mapping[str, tuple[frozenset[str], ...]],
) -> set[str]:
    """The definitions one production-caller step beyond a reached set."""
    return {identity for identity, sets in caller_sets.items()
            if identity not in reached and any(owners & reached for owners in sets)}


def _reached_definitions(
    roots: set[str], caller_sets: Mapping[str, tuple[frozenset[str], ...]],
) -> frozenset[str]:
    """Close the directly test-reached definitions over production callers."""
    reached = roots
    while True:
        grown = reached | _reached_step(reached, caller_sets)
        if grown == reached:
            return frozenset(reached)
        reached = grown


def _closed_definitions(
    direct: Mapping[str, str], caller_sets: Mapping[str, tuple[frozenset[str], ...]],
) -> frozenset[str]:
    """Keep definitions that are test-reached and have no outside production caller."""
    closed = _reached_definitions(set(direct), caller_sets)
    while True:
        supported = {
            identity: caller_sets[identity] for identity in closed
            if all(owners & closed for owners in caller_sets[identity])
        }
        kept = _reached_definitions(direct.keys() & supported.keys(), supported)
        if kept == closed:
            return closed
        closed = kept


def _unseen_reported_predecessors(
    current: str, reported: frozenset[str], seen: set[str],
    predecessors: Mapping[str, frozenset[str]],
) -> tuple[str, ...]:
    """The reported callers of one definition that the walk has not visited."""
    return tuple(
        predecessor for predecessor in predecessors.get(current, ())
        if predecessor in reported and predecessor not in seen
    )


def _reaching_test(
    identity: str, direct: Mapping[str, str], reported: frozenset[str],
    predecessors: Mapping[str, frozenset[str]],
) -> str:
    """Name a reaching test for a reported definition through reported callers."""
    tests = {direct[identity]} if identity in direct else set()
    frontier = [identity]
    seen = {identity}
    while frontier:
        current = frontier.pop()
        if current in direct:
            tests.add(direct[current])
        added = _unseen_reported_predecessors(current, reported, seen, predecessors)
        seen.update(added)
        frontier.extend(added)
    return min(tests)


def _direct_tests(
    functions: list[FunctionShape], consumers: Mapping[str, set[str]], candidates: Container[str],
) -> dict[str, str]:
    """Name a consuming test for each candidate a test file reaches."""
    direct: dict[str, str] = {}
    for function in functions:
        if function.identity not in candidates:
            continue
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


def _production_callers(
    functions: list[FunctionShape], uses: _ShapeUses,
) -> dict[str, tuple[frozenset[str], ...]]:
    """Record production references to eligible definitions."""
    known = {function.identity for function in functions}
    candidates = (
        function for function in functions
        if not function.protocol_method and not _has_direct_test(function, uses)
    )
    return {function.identity: _caller_sets(function, uses, known) for function in candidates}


def test_only_definitions(
    subjects: set[str], indexes: ShapeIndexes[FunctionShape],
) -> Iterator[tuple[FunctionShape, str]]:
    """Identify production definitions reached from a test file alone."""
    production = dict(_production_indexes(indexes))
    test_paths = indexes.keys() - production.keys()
    consumers = _test_consumers(indexes, test_paths)
    uses = _production_uses(indexes, production)
    functions = list(itertools.chain.from_iterable(
        production[path].functions for path in sorted(production)
    ))
    caller_sets = _production_callers(functions, uses)
    direct = _direct_tests(functions, consumers, caller_sets)
    reported = _closed_definitions(direct, caller_sets)
    predecessors = _predecessors(caller_sets)
    for function in functions:
        if function.path in subjects and function.identity in reported:
            yield function, _reaching_test(function.identity, direct, reported, predecessors)


def _has_use(
    function: FunctionShape, calls: Mapping[str, tuple[CallSite, ...]],
    references: Mapping[str, tuple[CallSite, ...]],
) -> bool:
    """Recognize outside calls and value references to a definition."""
    name = function.final_name
    return any(_outside_sites(calls.get(name, ()), function)) or any(
        _outside_sites(references.get(name, ()), function)
    )


def _has_direct_test(function: FunctionShape, uses: _ShapeUses) -> bool:
    return function.final_name in uses.tests or function.identity in uses.tests


def _has_no_use(function: FunctionShape, uses: _ShapeUses) -> bool:
    return not _has_direct_test(function, uses) and not _has_use(function, uses.calls, uses.references)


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


def _uncalled_findings(shape: _ShapeInput) -> list[Finding]:
    """Each candidate or orphan without an outside call, value reference or direct test."""
    findings: dict[str, Finding] = {}
    for function in (*shape.candidates, *shape.orphans):
        if (
            function.identity in findings or function.protocol_method
            or not _has_no_use(function, shape.uses)
        ):
            continue
        subject = (
            f"UNCALLED {function.identity} (0 call sites, no value reference or direct test; "
            "expected a direct test, an outside call or value reference, "
            "or the decision kept as data in its one owner)"
        )
        measurement = {
            RULE_FIELD: "UNCALLED",
            "file": function.path,
            NAME_FIELD: function.name,
            CALL_SITES_FIELD: 0,
            DIRECT_TEST_FIELD: False,
        }
        findings[function.identity] = Finding(
            subject, 1, _span(function), measurement,
            (_location(function),), rule=f"{ADAPTER.name}/UNCALLED",
        )
    return list(findings.values())


def _same_file_caller(
    shape: _ShapeInput, helper: FunctionShape, site: CallSite,
) -> FunctionShape | None:
    callers: dict[str | None, FunctionShape] = {
        function.identity: function
        for function in (*shape.functions, *shape.production_functions)
    }
    caller = callers.get(site.caller)
    if caller is None or caller.cc + helper.cc - 1 > shape.limit:
        return None
    return caller


def _cpf_helper_finding(
    shape: _ShapeInput, helper: FunctionShape, site: CallSite,
) -> Finding | None:
    if helper.is_method or site.path != helper.path:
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
            NAME_FIELD: helper.name,
            CALLER_FIELD: site.caller,
            HELPER_FIELD: helper.identity,
            HELPER_FILE_FIELD: helper.path,
            HELPER_NAME_FIELD: helper.name,
        }
        return Finding(
            subject, 1, _span(helper), measurement,
            (_location(helper),), rule=f"{ADAPTER.name}/CPF",
        )
    caller = _same_file_caller(shape, helper, site)
    if caller is None:
        return None
    subject = (
        f"CPF {helper.identity} -> {caller.identity} (1 call site, no direct "
        f"test; caller CC {caller.cc}, helper CC {helper.cc}, limit "
        f"{_number_text(shape.limit)} CC; expected inline the helper, or give "
        "it a direct test because it has a meaningful independent contract; "
        "never rename it or move it to another file)"
    )
    measurement = {
        RULE_FIELD: "CPF",
        CALL_SITES_FIELD: 1,
        DIRECT_TEST_FIELD: False,
        "file": helper.path,
        NAME_FIELD: helper.name,
        CALLER_FIELD: caller.identity,
        HELPER_FIELD: helper.identity,
        HELPER_FILE_FIELD: helper.path,
        HELPER_NAME_FIELD: helper.name,
        CALLER_CC_FIELD: caller.cc,
        HELPER_CC_FIELD: helper.cc,
        "limit": shape.limit,
    }
    return Finding(
        subject, 1, _span(helper), measurement,
        (_location(caller), _location(helper)), rule=f"{ADAPTER.name}/CPF",
    )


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
            measurement = {
                RULE_FIELD: "CPF",
                CALL_SITES_FIELD: 1,
                DIRECT_TEST_FIELD: False,
                "file": function.path,
                NAME_FIELD: function.name,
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
        finding = _cpf_helper_finding(shape, helper, site)
        if finding is not None:
            findings.append(finding)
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
            measurement = {
                RULE_FIELD: "PTW-SU",
                "file": function.path,
                NAME_FIELD: function.name,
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
    for function in shape.candidates:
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
    candidates = {function.identity: function for function in shape.candidates}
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
            measurement = {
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
    """The finding for two candidates whose bodies duplicate a run.

    A pair is left alone when one function contains the other, when the shorter
    body is empty, when the run falls outside the token window, or when the run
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
        not shape.spec.clone_min_tokens <= run <= CLONE_MAX_TOKENS
        or ratio < shape.spec.clone_similarity
    ):
        return None
    subject = (
        f"LTC {first.identity} <-> {second.identity} ({run} normalised "
        f"tokens, similarity {ratio:.2f}; limit {shape.spec.clone_min_tokens}"
        f"-{CLONE_MAX_TOKENS} tokens at similarity "
        f"{_number_text(shape.spec.clone_similarity)}; expected no duplicated "
        "run below the clone detector's 50-token minimum)"
    )
    measurement = {
        RULE_FIELD: "LTC",
        FIRST_FIELD: first.identity,
        SECOND_FIELD: second.identity,
        LONGEST_FIELD: run,
        RATIO_FIELD: ratio,
        TOKENS_FIELD: [len(first_tokens), len(second_tokens)],
        "limit": {
            MIN_TOKENS_FIELD: shape.spec.clone_min_tokens,
            MAX_TOKENS_FIELD: CLONE_MAX_TOKENS,
            SIMILARITY_FIELD: shape.spec.clone_similarity,
        },
    }
    return Finding(
        subject, 1, _span(first), measurement,
        (_location(first), _location(second)), rule=f"{ADAPTER.name}/LTC",
    )


def _ltc_findings(shape: _ShapeInput) -> list[Finding]:
    tokens = {
        function.identity: function.tokens
        for function in shape.candidates
    }
    by_identity = {
        function.identity: function for function in shape.candidates
    }
    findings = []
    for first, second in _clone_pairs(
        shape.candidates, tokens, shape.spec.clone_min_tokens
    ):
        finding = _clone_finding(
            shape, by_identity[first], by_identity[second], tokens
        )
        if finding is not None:
            findings.append(finding)
    return findings


RULES: tuple[Callable[[_ShapeInput], list[Finding]], ...] = (
    _uncalled_findings, _cpf_findings, _ptw_findings, _scc_findings,
    _ltc_findings,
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


def _run_shape(
    context: AdapterContext,
) -> CheckResult:
    """Measure selected definitions and evaluate function structure against the judged base and callers."""
    check = context.check
    start = time.monotonic()
    spec = check.spec
    assert isinstance(spec, _ShapeSpec)
    try:
        limit = _crap_limit(context.config, spec)
        base = diff_base(context.root, spec.base, resolved=context.base_override)
        if spec.scope == CHANGED_SCOPE and base.is_implicit_clean_head(context.root):
            return not_measured(
                check, start, context.prefix,
                "no change from HEAD to judge on a clean tree; pass --diff-base",
            )
        mark_step("shape analysis")
        driver_for = _shape_driver(context.language_drivers)
        shapes = _shape_inputs(
                     context,
                     spec,
                     limit,
                     base,
                     driver_for=driver_for)
    except (GateError, MeasurementUnavailableError, OSError, ValueError) as error:
        return configuration_error(check, start, context.prefix, error)
    return _finish_shape(context, start, shapes, base, spec)


def _finish_shape(
    context: AdapterContext, start: float, shapes: list[_ShapeInput], base: DiffBase, spec: _ShapeSpec,
) -> CheckResult:
    mark_step("shape rules")
    functions = set(itertools.chain.from_iterable(shape.functions + shape.orphans for shape in shapes))
    findings = sorted(
        itertools.chain.from_iterable(map(_findings, shapes)), key=lambda item: item.subject,
    )
    measurement = _shape_measurement(shapes, base, len(functions), context.prefix)
    return finish_ratchet(
        context.check,
        context.prefix,
        start,
        _shape_summary(spec, base, len(functions)),
        record=RatchetRecord(findings=findings, measurement=measurement),
    )


def _shape_measurement(shapes: list[_ShapeInput], base: DiffBase, count: int, prefix: str) -> Measurement:
    measurement: Measurement = {
        "functions": count,
        ADDED_FIELD: sum(len(shape.added) for shape in shapes),
        "base": base.measurement(),
    }
    sites = itertools.chain.from_iterable(shape.unresolved_calls for shape in shapes)
    unresolved: list[Measurement] = [
        {"file": site.path, "line": site.line, "target": site.target} for site in sites
    ]
    if unresolved:
        print(f"{prefix}: {len(unresolved)} unresolved calls", flush=True)
        return {**measurement, "unresolved_calls": unresolved}
    return measurement


def _shape_summary(spec: _ShapeSpec, base: DiffBase, count: int) -> str:
    if spec.scope == CHANGED_SCOPE and base.source != "base" and count == 0:
        return f"judged {base.commit}: no changed definitions"
    return f"{count} functions measured"


def _shape_driver(registry: LanguageRegistry) -> Callable[[str | None], ShapeDriver]:
    """Bind shape measurement to the supplied language records."""
    return driver_lookup(registry, "shape_facts")


_SHAPE_REASON = "not derived: no recorded origin; derivation is queue row GTD"


ADAPTER = AdapterDescriptor(
    "shape",
    (
        "scope", "base", "max_chain", "clone_min_tokens", "clone_similarity",
        "crap_check",
    ),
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
    layer=policy.SHAPE_LAYER,
    guidance=AdapterGuidance(
        principle=(
            "Improve the shape of a change by removing duplication and giving each abstraction a real "
            "purpose."
        ),
        fixes=(
            "Delete unused definitions and redundant forwarding functions.",
            "Replace cloned behavior with one cohesive implementation.",
            "Shorten single-caller chains and keep a helper only when it owns a clear responsibility.",
        ),
        refused=(
            "Shattering a duplicate into smaller clones.",
            "Moving lines into untested single-use helpers to qualify on complexity.",
        ),
    ),
    rules=catalog_rules(("python", "lisp", "bash"), "CPF", "PTW-SU", "SCC", "LTC", "UNCALLED"),
)
