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
import time
from collections.abc import Callable, Iterable, Iterator, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Final, Protocol

from . import policy
from .adapter_core import AdapterContext, AdapterDescriptor, LanguageRegistry, ProfileRule
from .files import (
    GitInspectionError,
    INTERPRETER_LANGUAGE,
    SOURCE_LANGUAGE_BY_SUFFIX,
    DiffBase,
    MeasurementUnavailableError,
    bounded_shebang,
    compare_hidden_paths,
    diff_base,
    git,
    is_python_blob,
    is_python_program,
    live_diff_paths,
    matching_rules,
    partition_languages,
    select_files,
    shebang_interpreter,
    source_languages,
    split_nul,
    untracked_files,
)
from .gate_result import (
    ADDED_FIELD,
    NAME_FIELD,
    CheckResult,
    RatchetRecord,
    configuration_error,
    finish_ratchet,
    not_measured,
)
from .languages import (
    BASH,
    PYTHON,
    CallSite,
    ElispCrapSpec,
    FileIndex,
    FunctionShape,
    ShapeDriver,
    ShapeIndexes,
    ShapeSources,
    is_native_test_path,
    is_test_path,
)
from .languages import driver_lookup
from .languages import shape_suites as _shape_suites
from .policy import (
    RULE_FIELD,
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
from .ratchet import Domain, Finding, Location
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
HELPER_FIELD: Final = "helper"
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


def _blob_language(path: str, content: bytes) -> str | None:
    if is_python_blob(path, content):
        return PYTHON
    interpreter = shebang_interpreter(bounded_shebang(content), path)
    suffix = Path(path).suffix.lower()
    return INTERPRETER_LANGUAGE.get(interpreter or "") or SOURCE_LANGUAGE_BY_SUFFIX.get(suffix)


def _base_inputs(
    sources: BaseSources, paths: set[str], context: AdapterContext, classes: set[str],
    selected: dict[str, str],
) -> dict[str, dict[str, bytes]]:
    groups: dict[str, dict[str, bytes]] = {}
    for path in sorted(paths & sources.regular_paths):
        content = sources.blob(path)
        language = _blob_language(path, content) or selected.get(path)
        if language is None:
            if not _selected_base_file(path, context, classes):
                continue
            language = PYTHON
        groups.setdefault(language, {})[path] = content
    return groups


def _selected_base_file(path: str, context: AdapterContext, classes: set[str]) -> bool:
    hits = matching_rules(path, context.config.rules)
    return len(hits) == 1 and hits[0][1].class_name in classes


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
    sites: Iterable[CallSite], names: set[str] | None,
) -> dict[str, tuple[CallSite, ...]]:
    grouped: dict[str, list[CallSite]] = {}
    for site in sites:
        if names is None or site.name in names:
            grouped.setdefault(site.name, []).append(site)
    return {name: tuple(matches) for name, matches in grouped.items()}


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
    settings: ElispCrapSpec | None
    suites: frozenset[str]

    def read(self, root: Path, sources: Mapping[str, bytes | None]) -> ShapeIndexes[FunctionShape]:
        request = ShapeSources(root, sources, suites=self.suites, complexity=self.settings)
        files = self.driver(request) if sources else {}
        references = files.references if isinstance(files, ShapeIndexes) else ()
        return ShapeIndexes(files, references)


def _source_kinds(context: AdapterContext, selected: set[str]) -> dict[str, str]:
    known = source_languages(context.root, context.inventory_files, context.config, context.classes)
    kinds = {}
    for path, language in known.items():
        if language is not None:
            kinds[path] = language
        elif path in selected or is_python_program(context.root, path):
            kinds[path] = PYTHON
    return kinds


def _test_file(path: str, language: str, suites: frozenset[str]) -> bool:
    if language == PYTHON:
        return is_test_path(path)
    return is_native_test_path(path, suites)


@dataclass(frozen=True, kw_only=True)
class _ShapeCorpus:
    production: list[str]
    inputs: set[str]
    current: list[str]
    historical: dict[str, bytes]
    sources: _ShapeReader


@dataclass(frozen=True, kw_only=True)
class _ShapeReferences:
    prior: dict[str, tuple[CallSite, ...]]
    current: _ShapeUses


@dataclass(frozen=True, kw_only=True)
class _ShapeTrees:
    indexes: dict[str, FileIndex[FunctionShape]]
    previous: dict[str, FileIndex[FunctionShape]]


@dataclass(frozen=True, kw_only=True)
class _ShapeDrivers:
    driver_for: Callable[[str], ShapeDriver]
    suites_for: Callable[[AdapterContext, str], frozenset[str]]


@dataclass(frozen=True, kw_only=True)
class _ShapeBaseline:
    diff: Diff
    base: BaseSources


def _shape_input(
    root: Path,
    spec: _ShapeSpec,
    limit: float,
    *,
    corpus: _ShapeCorpus,
    baseline: _ShapeBaseline,
) -> _ShapeInput:
    """Build the current and historical indexes shared by the rules."""
    diff = baseline.diff
    sources = corpus.sources
    scoped = scoped_paths([path for path in corpus.production if path in corpus.inputs], spec, diff)
    indexes = sources.read(root, dict.fromkeys(scoped))
    previous = sources.read(root, corpus.historical)
    prior = _prior_uses(previous, spec)
    base_functions = index_definitions(previous, sorted(diff.paths.intersection(scoped)))
    functions, added, candidates = _shape_functions(spec, diff, indexes, base_functions)
    names = {function.final_name for function in candidates} | prior.keys()
    current = _current_uses(root, sources, indexes, corpus.current, names)
    orphans = _shape_orphans(
                  baseline.base,
                  sources,
                  corpus.production,
                  reference_evidence=_ShapeReferences(prior=prior, current=current),
                  indexes_by_tree=_ShapeTrees(indexes=indexes, previous=previous))
    return _ShapeInput(functions, _base_complexities(base_functions), added, candidates,
                      orphans, current, spec, limit, tuple(scoped))


def _current_uses(
    root: Path, sources: _ShapeReader, indexes: ShapeIndexes[FunctionShape],
    current: list[str], names: set[str],
) -> _ShapeUses:
    if names:
        remaining = sources.read(root, dict.fromkeys(path for path in current if path not in indexes))
        indexes.update(remaining)
        indexes.references += remaining.references
    return _uses(indexes, names)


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
    base: BaseSources,
    sources: _ShapeReader,
    production: list[str],
    *,
    reference_evidence: _ShapeReferences,
    indexes_by_tree: _ShapeTrees,
) -> tuple[FunctionShape, ...]:
    prior = reference_evidence.prior
    previous = indexes_by_tree.previous
    if not prior:
        return ()
    historical_paths = indexes_by_tree.indexes.keys() & production & (base.regular_paths | previous.keys())
    candidates = {}
    for path in sorted(historical_paths):
        if matches := _orphan_candidates(indexes_by_tree.indexes[path], reference_evidence):
            candidates[path] = matches
    missing = {path: base.blob(path) for path in sorted(candidates.keys() - previous.keys())}
    previous.update(sources.read(base.root, missing))
    return _orphaned_functions(candidates, previous, prior)


@dataclass(frozen=True)
class _ShapePaths:
    selected: dict[str | None, list[str]]
    current: dict[str | None, list[str]]
    historical: dict[str, dict[str, bytes]]


def _language_paths(
    paths: _ShapePaths, language: str, suites: frozenset[str],
) -> tuple[list[str], list[str], dict[str, bytes]]:
    selected = paths.selected.get(language, ())
    production = [path for path in selected if not _test_file(path, language, suites)]
    current = list(dict.fromkeys([*paths.current.get(language, ()), *sorted(suites)]))
    previous = {
        path: content for path, content in paths.historical.get(language, {}).items()
        if language != BASH or not _test_file(path, language, suites)
    }
    return production, current, previous


def _shape_inputs(
    context: AdapterContext,
    spec: _ShapeSpec,
    limit: float,
    base: DiffBase,
    *,
    drivers: _ShapeDrivers,
) -> list[_ShapeInput]:
    diff = diff_lines(context.root, base.commit)
    selected, classes = select_files(context.config, context.check, context.inventory_files, context.classes)
    kinds = _source_kinds(context, set(selected))
    selected_kinds = {path: kinds[path] for path in selected}
    sources = BaseSources(context.root, base.commit)
    before_paths = _base_caller_paths(sources, spec, selected_kinds, diff)
    historical = _base_inputs(sources, before_paths, context, set(classes), selected_kinds)
    paths = _ShapePaths(partition_languages(selected_kinds), partition_languages(kinds), historical)
    active = set(selected_kinds.values()) or historical.keys() & {PYTHON}
    inputs = set(context.files)
    settings_spec = context.config.checks[spec.crap_check].spec
    settings = settings_spec if isinstance(settings_spec, ElispCrapSpec) else None
    shapes = []
    for language in sorted(active):
        suites = drivers.suites_for(context, language)
        production, current, previous = _language_paths(paths, language, suites)
        reader = _ShapeReader(drivers.driver_for(language), settings, suites)
        shapes.append(
            _shape_input(
                context.root,
                spec,
                limit,
                corpus=_ShapeCorpus(
                    production=production, inputs=inputs, current=current, historical=previous, sources=reader
                ),
                baseline=_ShapeBaseline(diff=diff, base=sources),
            )
        )
    return shapes


def _crap_limit(config: Config, spec: _ShapeSpec) -> float:
    check = config.checks.get(spec.crap_check)
    if check is None:
        known = ", ".join(config.checks) or "none"
        raise GateError(
            f"crap_check {spec.crap_check!r}: expected the id of a python_crap or elisp_crap "
            f"check, got an unknown check; known checks: {known}"
        )
    descriptor = check.descriptor
    if descriptor is None or not descriptor.coverage_scored_functions or check.threshold is None:
        raise GateError(
            f"crap_check {spec.crap_check!r}: expected the id of a python_crap or elisp_crap "
            f"check, got a {check.adapter} check"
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
    return sites[0] if len(sites) == 1 else None


def _outside(site: CallSite, function: FunctionShape) -> bool:
    if site.enclosing is not None:
        return function.identity not in site.enclosing
    return site.path != function.path or not function.start_line <= site.line <= function.end_line


def _cpf_call_site(shape: _ShapeInput, helper: FunctionShape) -> CallSite | None:
    """Find the single production call to a helper with no test or outside value reference."""
    if helper.final_name in shape.uses.tests:
        return None
    return _single_call_site(shape, helper)


def _outside_sites(sites: Iterable[CallSite], function: FunctionShape) -> Iterator[CallSite]:
    """Select occurrences outside the callable's own body."""
    return (site for site in sites if _outside(site, function))


def _has_no_use(function: FunctionShape, uses: _ShapeUses) -> bool:
    name = function.final_name
    return not (
        name in uses.tests
        or any(_outside_sites(uses.calls.get(name, ()), function))
        or any(_outside_sites(uses.references.get(name, ()), function))
    )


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
            (_location(function),),
        )
    return list(findings.values())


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
                (_location(function), _location(helper)),
            ))
            continue
        if not helper.is_method and site.path == helper.path:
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
            NAME_FIELD: helper.name,
            CALLER_FIELD: site.caller,
            HELPER_FIELD: helper.identity,
            HELPER_FILE_FIELD: helper.path,
            HELPER_NAME_FIELD: helper.name,
        }
        findings.append(Finding(
            subject, 1, _span(helper), measurement,
            (_location(helper),),
        ))
    return findings


def _ptw_findings(shape: _ShapeInput) -> list[Finding]:
    """Each candidate that is a pass-through wrapper with one untested call site."""
    findings = []
    for function in shape.candidates:
        wrapper = function.wrapper
        if (
            _single_call_site(shape, function) is not None
            and function.final_name not in shape.uses.tests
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
                (_location(function),),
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
                tuple(_location(member) for member in members),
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
        (_location(first), _location(second)),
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
                     drivers=_ShapeDrivers(driver_for=driver_for, suites_for=_shape_suites))
    except (GateError, MeasurementUnavailableError, OSError, ValueError) as error:
        return configuration_error(check, start, context.prefix, error)
    return _finish_shape(context, start, shapes, base, spec)


def _finish_shape(
    context: AdapterContext, start: float, shapes: list[_ShapeInput], base: DiffBase, spec: _ShapeSpec,
) -> CheckResult:
    mark_step("shape rules")
    functions = set(itertools.chain.from_iterable(shape.functions + shape.orphans for shape in shapes))
    measured = Domain.of_files(
        sorted({function.path for function in functions}),
        "the measured production files",
    )
    findings = sorted(
        itertools.chain.from_iterable(map(_findings, shapes)), key=lambda item: item.subject,
    )
    return finish_ratchet(
        context.check,
        context.prefix,
        start,
        _shape_summary(spec, base, len(functions)),
        record=RatchetRecord(findings=findings, entries=[], domain=measured, measurement={
            "functions": len(functions),
            ADDED_FIELD: sum(len(shape.added) for shape in shapes),
            "base": base.measurement(),
        }),
    )


def _shape_summary(spec: _ShapeSpec, base: DiffBase, count: int) -> str:
    if spec.scope == CHANGED_SCOPE and base.source != "base" and count == 0:
        return f"judged {base.commit}: no changed definitions"
    return f"{count} functions measured"


def _shape_driver(registry: LanguageRegistry) -> Callable[[str | None], ShapeDriver]:
    """Bind shape measurement to the supplied language records."""
    return driver_lookup(registry, "shape_facts", lambda record: record.shape_facts)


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
    measures="tree",
    profile_rule=ProfileRule(
        0, "shape_facts", required=True, coverage_priority=16, detector=True,
        limits=(("max_chain", 6), ("clone_min_tokens", 30), ("clone_similarity", 0.95)),
        limit_reasons={
            "max_chain": _SHAPE_REASON,
            "clone_min_tokens": _SHAPE_REASON,
            "clone_similarity": _SHAPE_REASON,
        },
    ),
    layer=policy.SHAPE_LAYER,
)
