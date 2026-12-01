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
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Protocol

from .files import (
    SOURCE_LANGUAGE_BY_SUFFIX,
    DiffBase,
    MeasurementUnavailableError,
    _INTERPRETER_LANGUAGE,
    _bounded_shebang,
    _git,
    _select_files,
    _shebang_interpreter,
    _split_nul,
    _untracked_files,
    compare_hidden_paths,
    diff_base,
    is_python_blob,
    is_python_program,
    live_diff_paths,
    matching_rules,
    partition_languages,
    source_languages,
)
from .gate_result import AdapterContext, CheckResult, _configuration_error, _finish_ratchet, _not_measured
from .languages import (
    PYTHON, CallSite, ElispCrapSpec, FileIndex, FunctionShape, ShapeDriver, _is_test_path,
    is_native_test_path,
)
from .policy import (
    AdapterName,
    Config,
    ConfigError,
    GateError,
    ParsedSpec,
    _integer,
    _number,
    _optional_string,
    _string,
)
from .ratchet import Domain, Finding, Location
from .runner import mark_step

METRIC_VERSION = "python-shape/1"
CHANGED_SCOPE = "changed"
TREE_SCOPE = "tree"
SCOPES = (CHANGED_SCOPE, TREE_SCOPE)
DEFAULT_MAX_CHAIN = 6
DEFAULT_CLONE_MIN_TOKENS = 30
DEFAULT_CLONE_SIMILARITY = 0.95
CLONE_MAX_TOKENS = 49


@dataclass(frozen=True)
class ShapeSpec:
    scope: str
    base: str
    max_chain: int
    clone_min_tokens: int
    clone_similarity: float
    crap_check: str


def _shape_spec(
    raw: dict[str, object], root: Path, path: Path, full_key: str
) -> ParsedSpec:
    scope = _optional_string(raw, "scope", "changed", path, full_key)
    if scope not in SCOPES:
        raise ConfigError(
            f"{path}: {full_key}.scope: expected one of changed, tree; "
            f"got {scope!r}"
        )
    similarity = _number(
        raw,
        "clone_similarity",
        path,
        f"{full_key}.clone_similarity",
        default=DEFAULT_CLONE_SIMILARITY,
        minimum=0.5,
    )
    if similarity > 1.0:
        raise ConfigError(
            f"{path}: {full_key}.clone_similarity: expected a finite number "
            f"in [0.5, 1.0], got {similarity:g}"
        )
    spec = ShapeSpec(
        scope,
        _string(raw, "base", path, f"{full_key}.base"),
        _integer(
            raw, "max_chain", path, f"{full_key}.max_chain",
            default=DEFAULT_MAX_CHAIN, minimum=1,
        ),
        _integer(
            raw, "clone_min_tokens", path, f"{full_key}.clone_min_tokens",
            default=DEFAULT_CLONE_MIN_TOKENS, minimum=20,
            maximum=CLONE_MAX_TOKENS,
        ),
        similarity,
        _string(raw, "crap_check", path, f"{full_key}.crap_check"),
    )
    return ParsedSpec(spec, METRIC_VERSION, ("duplication",), threshold=0, diff_reference=spec.base)


@dataclass(frozen=True)
class Diff:
    """What the diff adds: its paths, its added lines and its new files."""

    paths: frozenset[str]
    added: dict[str, frozenset[int]]
    whole: frozenset[str]


@dataclass(frozen=True)
class ShapeInput:
    functions: tuple[FunctionShape, ...]
    before: dict[str, dict[str, int]]
    added: tuple[FunctionShape, ...]
    candidates: tuple[FunctionShape, ...]
    orphans: tuple[FunctionShape, ...]
    calls: dict[str, tuple[CallSite, ...]]
    tests: frozenset[str]
    spec: ShapeSpec
    limit: float
    paths: tuple[str, ...] = ()


def _after_path(header: str) -> str | None:
    """The after path of a diff header, or None when the diff deletes the file."""
    if header == "/dev/null":
        return None
    if header.startswith('"'):
        raise GateError(
            f"shape diff: quoted path {header}; expected an unquoted path"
        )
    return header.removeprefix("b/")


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


def _live_added_lines(root: Path, base: str, path: str, source_bytes: bytes) -> set[int]:
    previous = _git(root, ["show", f"{base}:{path}"], "shape base content")
    with TemporaryDirectory(prefix="qg-live-diff-") as directory:
        before, after = Path(directory) / "before", Path(directory) / "after"
        before.write_bytes(previous)
        after.write_bytes(source_bytes)
        patch = _git(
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


def _diff_lines(root: Path, base: str) -> Diff:
    """The added line numbers of every changed path, and new whole files."""
    raw = _git(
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
    untracked = frozenset(_untracked_files(root, "shape untracked-file selection"))
    changed_paths = frozenset(paths) | untracked
    return Diff(
        changed_paths,
        {name: frozenset(lines) for name, lines in added.items()},
        untracked | new_live_paths,
    )


class _BaseSources:
    """Git tree entries and their parsed indexes, loaded on demand."""

    def __init__(self, root: Path, base: str) -> None:
        self.root = root
        self.base = base
        entries = _split_nul(_git(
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
        return _git(
            self.root, ["show", f"{self.base}:{relative}"],
            f"shape base content for {relative}",
        )


def _base_caller_paths(
    sources: _BaseSources, spec: ShapeSpec, selected: dict[str, str], diff: Diff,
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
    interpreter = _shebang_interpreter(_bounded_shebang(content), path)
    suffix = Path(path).suffix.lower()
    return _INTERPRETER_LANGUAGE.get(interpreter or "") or SOURCE_LANGUAGE_BY_SUFFIX.get(suffix)


def _base_inputs(
    sources: _BaseSources, paths: set[str], context: AdapterContext, classes: set[str],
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


def _definitions(
    indexes: Mapping[str, FileIndex[FunctionShape]], paths: list[str],
) -> dict[str, dict[str, FunctionShape]]:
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


def _touched(
    spec: _Scoped, diff: Diff, function: _SourceSpan,
) -> bool:
    """A tree run evaluates every function; a changed run the ones it touches."""
    if spec.scope == "tree" or function.path in diff.whole:
        return True
    return any(
        function.start_line <= line <= function.end_line
        for line in diff.added.get(function.path, frozenset())
    )


def _changed_functions[Function: FunctionShape](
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


def _uses(
    indexes: list[FileIndex[FunctionShape]], names: set[str],
) -> tuple[dict[str, tuple[CallSite, ...]], frozenset[str]]:
    """Group matching production call sites and gather the names tests mention."""
    calls: dict[str, list[CallSite]] = {}
    tests: set[str] = set()
    for index in indexes:
        tests.update(index.tests)
        if index.is_test:
            continue
        for site in index.calls:
            if site.name in names:
                calls.setdefault(site.name, []).append(site)
    return (
        {name: tuple(sites) for name, sites in calls.items()},
        frozenset(tests),
    )


def _selected_functions(
    indexes: dict[str, FileIndex[FunctionShape]], select: Callable[[FunctionShape], bool],
) -> tuple[FunctionShape, ...]:
    return tuple(
        function
        for index in indexes.values() for function in index.functions
        if select(function)
    )


def _scoped_paths(production: list[str], spec: _Scoped, diff: Diff) -> list[str]:
    if spec.scope == "tree":
        return production
    return [path for path in production if path in diff.paths]


def _orphan_candidates(
    index: FileIndex[FunctionShape], prior_calls: dict[str, tuple[CallSite, ...]],
    calls: dict[str, tuple[CallSite, ...]], tests: frozenset[str],
) -> list[FunctionShape]:
    return [
        function for function in index.functions
        if function.final_name in prior_calls and _has_no_use(function, calls, tests)
    ]


def _orphaned_functions(
    candidates: dict[str, list[FunctionShape]], previous: dict[str, FileIndex[FunctionShape]],
    prior_calls: dict[str, tuple[CallSite, ...]],
) -> tuple[FunctionShape, ...]:
    orphans = []
    for path, functions in candidates.items():
        if not functions:
            continue
        definitions = _definitions(previous, [path])[path]
        for function in functions:
            before = definitions.get(function.identity)
            if before is not None and _called_outside(prior_calls, before):
                orphans.append(function)
    return tuple(orphans)


def _shape_functions(
    spec: ShapeSpec, diff: Diff, indexes: dict[str, FileIndex[FunctionShape]],
    before: dict[str, dict[str, FunctionShape]],
) -> tuple[tuple[FunctionShape, ...], tuple[FunctionShape, ...], tuple[FunctionShape, ...]]:
    if spec.scope == "tree":
        functions, added = _tree_selection(indexes, diff)
        return functions, added, functions
    functions = _changed_functions(indexes, before)
    added = _added_functions(functions, before)
    return functions, added, added


@dataclass(frozen=True)
class ShapeSources:
    driver: ShapeDriver
    settings: ElispCrapSpec | None
    suites: frozenset[str]

    def read(self, root: Path, sources: Mapping[str, bytes | None]) -> dict[str, FileIndex[FunctionShape]]:
        return self.driver(root, sources, self.suites, self.settings) if sources else {}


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
        return _is_test_path(path)
    return is_native_test_path(path, suites)


def _shape_input(
    root: Path, spec: ShapeSpec, limit: float, diff: Diff, production: list[str],
    inputs: set[str], current: list[str], historical: dict[str, bytes],
    base: _BaseSources, sources: ShapeSources,
) -> ShapeInput:
    """Build the current and historical indexes shared by the rules."""
    scoped = _scoped_paths([path for path in production if path in inputs], spec, diff)
    indexes = sources.read(root, dict.fromkeys(scoped))
    previous = sources.read(root, historical)
    prior_calls = _prior_call_sites(previous, spec)
    base_functions = _definitions(previous, sorted(diff.paths.intersection(scoped)))
    functions, added, candidates = _shape_functions(spec, diff, indexes, base_functions)
    names = {function.final_name for function in candidates} | prior_calls.keys()
    calls, tests = _current_call_sites(root, sources, indexes, current, names)
    orphans = _shape_orphans(base, sources, production, indexes, previous, prior_calls, calls, tests)
    return ShapeInput(functions, _base_complexities(base_functions), added, candidates,
                      orphans, calls, tests, spec, limit, tuple(scoped))


def _current_call_sites(
    root: Path, sources: ShapeSources, indexes: dict[str, FileIndex[FunctionShape]],
    current: list[str], names: set[str],
) -> tuple[dict[str, tuple[CallSite, ...]], frozenset[str]]:
    if names:
        indexes.update(sources.read(root, dict.fromkeys(path for path in current if path not in indexes)))
    return _uses(list(indexes.values()), names)


def _prior_call_sites(
    previous: dict[str, FileIndex[FunctionShape]], spec: ShapeSpec,
) -> dict[str, tuple[CallSite, ...]]:
    if spec.scope != "changed":
        return {}
    prior_names = {site.name for index in previous.values() for site in index.calls}
    calls, _tests = _uses(list(previous.values()), prior_names)
    return calls


def _shape_orphans(
    base: _BaseSources, sources: ShapeSources, production: list[str],
    indexes: dict[str, FileIndex[FunctionShape]],
    previous: dict[str, FileIndex[FunctionShape]], prior_calls: dict[str, tuple[CallSite, ...]],
    calls: dict[str, tuple[CallSite, ...]], tests: frozenset[str],
) -> tuple[FunctionShape, ...]:
    if not prior_calls:
        return ()
    historical_paths = indexes.keys() & production & (base.regular_paths | previous.keys())
    candidates = {
        path: _orphan_candidates(indexes[path], prior_calls, calls, tests)
        for path in sorted(historical_paths)
    }
    for path in sorted(candidates.keys() - previous.keys()):
        if candidates[path]:
            previous.update(sources.read(base.root, {path: base.blob(path)}))
    return _orphaned_functions(candidates, previous, prior_calls)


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
        if not _test_file(path, language, suites)
    }
    return production, current, previous


def _shape_inputs(
    context: AdapterContext, spec: ShapeSpec, limit: float, base: DiffBase,
    driver_for: Callable[[str], ShapeDriver], suites_for: Callable[[AdapterContext, str], frozenset[str]],
) -> list[ShapeInput]:
    diff = _diff_lines(context.root, base.commit)
    selected, classes = _select_files(context.config, context.check, context.inventory_files, context.classes)
    kinds = _source_kinds(context, set(selected))
    selected_kinds = {path: kinds[path] for path in selected}
    sources = _BaseSources(context.root, base.commit)
    before_paths = _base_caller_paths(sources, spec, selected_kinds, diff)
    historical = _base_inputs(sources, before_paths, context, set(classes), selected_kinds)
    paths = _ShapePaths(partition_languages(selected_kinds), partition_languages(kinds), historical)
    active = set(selected_kinds.values()) or historical.keys() & {PYTHON}
    inputs = set(context.files)
    settings_spec = context.config.checks[spec.crap_check].spec
    settings = settings_spec if isinstance(settings_spec, ElispCrapSpec) else None
    shapes = []
    for language in sorted(active):
        suites = suites_for(context, language)
        production, current, previous = _language_paths(paths, language, suites)
        reader = ShapeSources(driver_for(language), settings, suites)
        shapes.append(_shape_input(
            context.root, spec, limit, diff, production, inputs, current, previous, sources, reader,
        ))
    return shapes


def _crap_limit(config: Config, spec: ShapeSpec) -> float:
    check = config.checks.get(spec.crap_check)
    if check is None:
        known = ", ".join(config.checks) or "none"
        raise GateError(
            f"crap_check {spec.crap_check!r}: expected the id of a python_crap or elisp_crap "
            f"check, got an unknown check; known checks: {known}"
        )
    if check.adapter not in (AdapterName.PYTHON_CRAP, AdapterName.ELISP_CRAP) or check.threshold is None:
        raise GateError(
            f"crap_check {spec.crap_check!r}: expected the id of a python_crap or elisp_crap "
            f"check, got a {check.adapter} check"
        )
    return check.threshold


def _single_call_site(
    shape: ShapeInput, function: FunctionShape, *, untested: bool = False
) -> CallSite | None:
    """The function's one call site outside its own body, if it has exactly one."""
    if untested and function.final_name in shape.tests:
        return None
    sites = [
        site for site in shape.calls.get(function.final_name, ())
        if _outside(site, function)
    ]
    return sites[0] if len(sites) == 1 else None


def _outside(site: CallSite, function: FunctionShape) -> bool:
    return site.path != function.path or not function.start_line <= site.line <= function.end_line


def _called_outside(
    calls: dict[str, tuple[CallSite, ...]], function: FunctionShape,
) -> bool:
    """Whether a call outside the function's own body names it."""
    return any(
        _outside(site, function) for site in calls.get(function.final_name, ())
    )


def _has_no_use(
    function: FunctionShape, calls: dict[str, tuple[CallSite, ...]], tests: frozenset[str],
) -> bool:
    return function.final_name not in tests and not _called_outside(calls, function)


def _span(function: FunctionShape) -> str:
    return f"{function.path}:{function.start_line}-{function.end_line}"


def _location(function: FunctionShape) -> Location:
    return Location(function.path, function.start_line, function.end_line)


def _number_text(value: float) -> str:
    return f"{value:g}"


def _cpf_targets(
    shape: ShapeInput
) -> dict[str | None, tuple[int, FunctionShape]]:
    """The functions the diff lowered from above the CRAP limit to at most it."""
    targets: dict[str | None, tuple[int, FunctionShape]] = {}
    for function in shape.functions:
        before = shape.before.get(function.path, {}).get(function.identity)
        if before is not None and before > shape.limit >= function.cc:
            targets[function.identity] = (before, function)
    return targets


def _uncalled_findings(shape: ShapeInput) -> list[Finding]:
    """Each candidate or orphan that no outside call or direct test names."""
    findings: dict[str, Finding] = {}
    for function in (*shape.candidates, *shape.orphans):
        if function.identity in findings or not _has_no_use(function, shape.calls, shape.tests):
            continue
        subject = (
            f"UNCALLED {function.identity} (0 call sites, no direct test; "
            "limit 0 call sites with no direct test; expected a direct test, "
            "a call by name, or the decision kept as data in its one owner)"
        )
        measurement = {
            "rule": "UNCALLED",
            "file": function.path,
            "name": function.name,
            "call_sites": 0,
            "direct_test": False,
        }
        findings[function.identity] = Finding(
            subject, 1, _span(function), measurement,
            (_location(function),),
        )
    return list(findings.values())


def _cpf_findings(shape: ShapeInput) -> list[Finding]:
    """Each added untested single-use helper, and each one inside a payoff target."""
    targets = _cpf_targets(shape)
    findings = []
    for helper in shape.added:
        site = _single_call_site(shape, helper, untested=True)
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
                "rule": "CPF",
                "call_sites": 1,
                "direct_test": False,
                "file": function.path,
                "name": function.name,
                "caller": function.identity,
                "helper": helper.identity,
                "helper_file": helper.path,
                "helper_name": helper.name,
                "cc_before": before,
                "cc_after": function.cc,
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
            "rule": "CPF",
            "call_sites": 1,
            "direct_test": False,
            "file": helper.path,
            "name": helper.name,
            "caller": site.caller,
            "helper": helper.identity,
            "helper_file": helper.path,
            "helper_name": helper.name,
        }
        findings.append(Finding(
            subject, 1, _span(helper), measurement,
            (_location(helper),),
        ))
    return findings


def _ptw_findings(shape: ShapeInput) -> list[Finding]:
    """Each candidate that is a pass-through wrapper with one untested call site."""
    findings = []
    for function in shape.candidates:
        wrapper = function.wrapper
        if (
            _single_call_site(shape, function) is not None
            and function.final_name not in shape.tests
            and wrapper is not None
        ):
            subject = (
                f"PTW-SU {function.identity} -> {wrapper.callee} (forwards "
                f"{', '.join(wrapper.forwarded)}, {wrapper.constants} constants, "
                "1 call site, no direct test; limit 1 call site with no direct "
                "test; expected a direct test, a second caller, or no wrapper)"
            )
            measurement = {
                "rule": "PTW-SU",
                "file": function.path,
                "name": function.name,
                "callee": wrapper.callee,
                "forwarded": list(wrapper.forwarded),
                "constants": wrapper.constants,
                "call_sites": 1,
                "direct_test": False,
            }
            findings.append(Finding(
                subject, 1, _span(function), measurement,
                (_location(function),),
            ))
    return findings


def _chain_edges(
    shape: ShapeInput, candidates: dict[str, FunctionShape]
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


def _scc_findings(shape: ShapeInput) -> list[Finding]:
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
                "rule": "SCC",
                "chain_depth": len(chain),
                "chain": list(chain),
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
    shape: ShapeInput, first: FunctionShape, second: FunctionShape,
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
        "rule": "LTC",
        "first": first.identity,
        "second": second.identity,
        "longest": run,
        "ratio": ratio,
        "tokens": [len(first_tokens), len(second_tokens)],
        "limit": {
            "min_tokens": shape.spec.clone_min_tokens,
            "max_tokens": CLONE_MAX_TOKENS,
            "similarity": shape.spec.clone_similarity,
        },
    }
    return Finding(
        subject, 1, _span(first), measurement,
        (_location(first), _location(second)),
    )


def _ltc_findings(shape: ShapeInput) -> list[Finding]:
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


RULES: tuple[Callable[[ShapeInput], list[Finding]], ...] = (
    _uncalled_findings, _cpf_findings, _ptw_findings, _scc_findings,
    _ltc_findings,
)


def _findings(shape: ShapeInput) -> list[Finding]:
    """One finding per violation of any rule, in subject order."""
    findings = [
        finding
        for rule in RULES
        for finding in rule(shape)
    ]
    findings.sort(key=lambda item: item.subject)
    return findings


def _run_shape(
    context: AdapterContext, *, driver_for: Callable[[str], ShapeDriver],
    suites_for: Callable[[AdapterContext, str], frozenset[str]],
) -> CheckResult:
    check = context.check
    start = time.monotonic()
    spec = check.spec
    assert isinstance(spec, ShapeSpec)
    try:
        limit = _crap_limit(context.config, spec)
        base = diff_base(context.root, spec.base, resolved=context.base_override)
        if spec.scope == "changed" and base.is_implicit_clean_head(context.root):
            return _not_measured(
                check, start, context.prefix,
                "no change from HEAD to judge on a clean tree; pass --diff-base or QG_DIFF_BASE",
            )
        mark_step("shape analysis")
        shapes = _shape_inputs(context, spec, limit, base, driver_for, suites_for)
    except (GateError, MeasurementUnavailableError, OSError, ValueError) as error:
        return _configuration_error(check, start, context.prefix, error)
    return _finish_shape(context, start, shapes, base, spec)


def _finish_shape(
    context: AdapterContext, start: float, shapes: list[ShapeInput], base: DiffBase, spec: ShapeSpec,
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
    return _finish_ratchet(
        context.check, findings, [], context.prefix, start, measured,
        _shape_summary(spec, base, len(functions)),
        measurement={
            "functions": len(functions),
            "added": sum(len(shape.added) for shape in shapes),
            "base": base.measurement(),
        },
    )


def _shape_summary(spec: ShapeSpec, base: DiffBase, count: int) -> str:
    if spec.scope == "changed" and base.source != "base" and count == 0:
        return f"judged {base.commit}: no changed definitions"
    return f"{count} functions measured"
