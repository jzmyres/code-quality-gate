"""Measure the cost of a Git diff from its changed blobs and path metadata."""
from __future__ import annotations

from collections import Counter
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass
from functools import cached_property, partial
from pathlib import Path
from typing import Hashable

from . import languages, module_graph, policy
from .files import (
    MeasurementUnavailableError as MeasurementUnavailableError,
    split_nul,
    matching_rules,
    run_git as run_git,
    source_language,
)
from .runner import temporary_directory
from .tools import load_tools

Cost = dict[str, int | dict[str, str]]
Counts = tuple[int, int]
SourceDriver = Callable[[Path, str], Iterable[Hashable]]
DriverLookup = Callable[[str, str | None], SourceDriver]

_POLICY = "quality-gate.toml"
_LOCK = "tools.lock.toml"
GIT_DIFF_OPTIONS = ("--no-renames", "--no-ext-diff", "--no-textconv", "--ignore-submodules=none")
NUL_OUTPUT = "-z"
_DIFF = ["diff", *GIT_DIFF_OPTIONS, NUL_OUTPUT]


type _PolicyKey = tuple[str | int, ...]


@dataclass(frozen=True)
class _ChangedPath:
    path: str
    old_mode: str
    new_mode: str


@dataclass(frozen=True)
class _SourcePolicy:
    code_patterns: tuple[str, ...]
    code_shebangs: tuple[str, ...]


def _changed_paths(root: Path, base: str, head: str) -> list[_ChangedPath]:
    raw = run_git(root, [*_DIFF, "--raw", base, head, "--"], "change-cost paths").stdout
    records = iter(split_nul(raw))
    return [_ChangedPath(path, *header[1:].split()[:2])
            for header, path in zip(records, records, strict=True)]


class _Endpoint:
    def __init__(self, repo: Path, revision: str, stage: Path, modes: dict[str, str]) -> None:
        self.repo = repo
        self.revision = revision
        self.stage = stage
        self.modes = modes

    def blob(self, path: str) -> bytes:
        return run_git(self.repo, ["show", f"{self.revision}:{path}"], f"change cost of {path}").stdout

    @cached_property
    def policy_data(self) -> policy.RawTable:
        mode = self.modes.get(_POLICY)
        if mode is None:
            raw = run_git(self.repo, ["ls-tree", self.revision, "--", _POLICY], "change-cost policy").stdout
            mode = raw.decode("ascii").partition(" ")[0]
        if mode in {"", "000000"}:
            return {}
        if not mode.startswith("100"):
            raise MeasurementUnavailableError(f"{_POLICY}: expected a regular file")
        try:
            loaded = policy.decode_policy(self.blob(_POLICY), _POLICY)
        except policy.ConfigError as error:
            assert error.__cause__ is not None
            raise error.__cause__ from None
        return loaded.document

    @cached_property
    def tree_paths(self) -> set[str]:
        raw = run_git(self.repo, ["ls-tree", "-r", "-z", self.revision], "change-cost module paths").stdout
        return {record.partition("\t")[2] for record in split_nul(raw) if record.startswith("100")}

    @cached_property
    def source_policy(self) -> _SourcePolicy:
        path = Path(_POLICY)
        code = policy.read_scalar(
            path, policy.CODE_KEY, self.policy_data.get(policy.CODE_KEY, {}), policy.POLICY_TABLE
        )
        return _SourcePolicy(
            policy.optional_string_list(code, "patterns", path, "code.patterns"),
            policy.optional_string_list(code, "shebangs", path, "code.shebangs"),
        )

    def stage_blob(self, path: str) -> Path:
        target = self.stage / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(self.blob(path))
        return target

    @cached_property
    def sources(self) -> dict[str, str | None]:
        sources = {}
        for path, mode in self.modes.items():
            if not mode.startswith("100") or path in {_POLICY, _LOCK}:
                continue
            target = self.stage_blob(path)
            source = source_language(target, path, self.source_policy)
            language = languages.comment_language(path, source.language)
            if source.code or language in {languages.PYTHON, languages.LISP, languages.BASH}:
                sources[path] = language
        return sources

    def source_items(self, kind: str, driver_for: DriverLookup) -> Iterator[Hashable]:
        for path, language in self.sources.items():
            try:
                driver = driver_for(kind, language)
                yield from driver(self.stage, path)
            except Exception as error:
                reason = str(error).strip() or type(error).__name__
                raise MeasurementUnavailableError(f"{path}: {reason}") from error

    @cached_property
    def module_map(self) -> dict[str, policy.ModuleDef]:
        if policy.MODULES_KEY in self.policy_data:
            return policy.parse_modules(self.policy_data, Path(_POLICY))
        return {}

    @cached_property
    def code_rules(self) -> tuple[policy.Rule, ...]:
        path = Path(_POLICY)
        document = self.policy_data
        rules = policy.parse_rules(document, path)
        classes = policy.read_scalar(
            path, policy.CLASSES_KEY, document.get(policy.CLASSES_KEY, {}), policy.POLICY_TABLE
        )
        code_rules = []
        for rule in rules:
            row = policy.read_scalar(
                path, f"classes.{rule.class_name}", classes.get(rule.class_name, {}), policy.POLICY_TABLE,
            )
            if row.get(policy.CODE_KEY) is True:
                code_rules.append(rule)
        return tuple(code_rules)

    def occupied_modules(self) -> set[str]:
        if not self.module_map:
            return set()
        patterns = self.code_rules
        paths = frozenset(path for path in self.tree_paths if matching_rules(path, patterns))
        owners, _ = module_graph.resolve_ownership(self.module_map, paths, paths)
        return set(owners.values())

    def tool_pins(self) -> Iterable[Hashable]:
        if self.modes[_LOCK] == "000000":
            return ()
        if not self.modes[_LOCK].startswith("100"):
            raise MeasurementUnavailableError(f"{_LOCK}: expected a regular file")
        return load_tools(self.stage_blob(_LOCK)).values()


def _policy_keys(table: policy.RawTable, prefix: _PolicyKey = ()) -> Iterator[_PolicyKey]:
    for key, value in table.items():
        path = (*prefix, key)
        yield path
        if isinstance(value, dict):
            yield from _policy_keys(value, path)
        elif isinstance(value, list):
            for index, item in enumerate(value):
                if isinstance(item, dict):
                    yield from _policy_keys(item, (*path, index))


def _compare(before: Iterable[Hashable], after: Iterable[Hashable]) -> Counts:
    old, new = Counter(before), Counter(after)
    return (new - old).total(), (old - new).total()


def _lines(root: Path, base: str, head: str) -> Counts:
    raw = run_git(root, [*_DIFF, "--numstat", base, head, "--"], "change-cost lines").stdout
    added, removed = 0, 0
    for row in split_nul(raw):
        plus, minus, path = row.split("\t", 2)
        if plus == "-":
            raise MeasurementUnavailableError(f"{path}: Git numstat reports binary content")
        added += int(plus)
        removed += int(minus)
    return added, removed


def _files(paths: list[_ChangedPath]) -> Counts:
    return sum(row.old_mode == "000000" for row in paths), sum(row.new_mode == "000000" for row in paths)


def _modules(before: _Endpoint, after: _Endpoint, paths: list[_ChangedPath]) -> Counts:
    changed_membership = any(
        row.old_mode.startswith("100") != row.new_mode.startswith("100") for row in paths
    )
    if not changed_membership and _POLICY not in before.modes:
        return 0, 0
    return _compare(before.occupied_modules(), after.occupied_modules())


def _policy_change(before: _Endpoint, after: _Endpoint) -> Counts:
    if _POLICY not in before.modes:
        return 0, 0
    return _compare(_policy_keys(before.policy_data), _policy_keys(after.policy_data))


def _tool_change(before: _Endpoint, after: _Endpoint) -> Counts:
    if _LOCK not in before.modes:
        return 0, 0
    return _compare(before.tool_pins(), after.tool_pins())


_LINES = "lines"
_FILES = "files"
_MODULES = "modules"
_IMPORT_EDGES = "import_edges"
_POLICY_KEYS = "policy_keys"
_TOOL_PINS = "tool_pins"
DEFINITIONS = "definitions"
OUTGOING_EDGES = "outgoing_edges"
ENVIRONMENT_READS = "environment_reads"

_FIELDS = (
    _LINES, DEFINITIONS, _FILES, _MODULES, _IMPORT_EDGES, _POLICY_KEYS,
    "cli_options", ENVIRONMENT_READS, _TOOL_PINS,
)


def _record(report: Cost, name: str, measure: Callable[[], Counts]) -> None:
    added: int | dict[str, str]
    removed: int | dict[str, str]
    try:
        added, removed = measure()
    except Exception as error:
        added = removed = _unavailable(error)
    report[f"{name}_added"] = added
    report[f"{name}_removed"] = removed


def _source_change(before: _Endpoint, after: _Endpoint, kind: str, driver_for: DriverLookup) -> Counts:
    old = before.source_items(kind, driver_for)
    new = after.source_items(kind, driver_for)
    return _compare(old, new)


def _environment_change(before: _Endpoint, after: _Endpoint, driver_for: DriverLookup) -> Counts:
    old = Counter(before.source_items(ENVIRONMENT_READS, driver_for))
    new = Counter(after.source_items(ENVIRONMENT_READS, driver_for))
    added, removed = new - old, old - new
    computed = min((
        row[1] for row in added.keys() | removed.keys()
        if isinstance(row, tuple) and row[0] == "computed" and isinstance(row[1], str)
    ), default=None)
    if computed is not None:
        raise MeasurementUnavailableError(f"{computed}: a changed computed environment access may be a read")
    return added.total(), removed.total()


def _measure_diff(
    root: Path, base: str, head: str, stage: Path, driver_for: DriverLookup,
) -> Cost:
    paths = _changed_paths(root, base, head)
    before = _Endpoint(root, base, stage / "before", {row.path: row.old_mode for row in paths})
    after = _Endpoint(root, head, stage / "after", {row.path: row.new_mode for row in paths})
    files = _files(paths)
    measures: dict[str, Callable[[], Counts]] = {
        _LINES: lambda: _lines(root, base, head),
        DEFINITIONS: lambda: _source_change(before, after, DEFINITIONS, driver_for),
        _FILES: lambda: files,
        _MODULES: partial(_modules, before, after, paths),
        _IMPORT_EDGES: lambda: _source_change(before, after, OUTGOING_EDGES, driver_for),
        _POLICY_KEYS: partial(_policy_change, before, after),
        ENVIRONMENT_READS: partial(_environment_change, before, after, driver_for),
        _TOOL_PINS: partial(_tool_change, before, after),
    }
    unavailable = _unavailable("no language-neutral CLI option driver")
    report: Cost = {"cli_options_added": unavailable, "cli_options_removed": unavailable}
    for name, measure in measures.items():
        _record(report, name, measure)
    return report


def _unavailable(reason: str | Exception) -> dict[str, str]:
    return dict(status="not measured", reason=str(reason).strip() or type(reason).__name__)


def measure(root: Path, base: str, head: str | None, *, driver_for: DriverLookup) -> Cost:
    """Compare commit trees for edits, dependency changes and new environment reads."""
    try:
        if head is None:
            raise MeasurementUnavailableError("the candidate revision is unavailable")
        with temporary_directory(prefix="qg-change-cost-") as directory:
            return _measure_diff(root, base, head, Path(directory), driver_for)
    except Exception as error:
        missing = _unavailable(error)
        return {f"{field}_{direction}": missing for field in _FIELDS for direction in ("added", "removed")}
