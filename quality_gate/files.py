"""Repository resolution, file enumeration, inventory and hygiene.

BUILTIN_RESULT_KINDS is the shared set of results reported on every
check run. The runner, decision rule and command dispatch all read it.
"""
from __future__ import annotations

import fnmatch
import hashlib
import os
import re
import shlex
import stat
import sys
from collections import deque
from collections.abc import Callable, Iterable, Iterator, Mapping
from contextlib import suppress
from dataclasses import dataclass, field, replace
from itertools import product
from pathlib import Path, PurePosixPath
from typing import NotRequired, Protocol, TypedDict, runtime_checkable

from .policy import (
    STANDALONE_BUILTINS as STANDALONE_BUILTINS,
)
from .policy import (
    CheckDef,
    Config,
    ConfigError,
    GateError,
    Rule,
    UnsupportedError,
    UsageError,
)
from .runner import RunLimits, RunResult, execution_outcome, temporary_directory
from .runner import run as run

PYTHON_SUFFIX = ".py"
ELISP_SUFFIX = ".el"
SHEBANG_LIMIT = 4096
_GIT_INSPECTION_BUDGET_SECONDS = 600
SOURCE_LANGUAGE_BY_SUFFIX = {
    PYTHON_SUFFIX: "python",
    ".sh": "bash",
    ".bash": "bash",
    ".el": "lisp",
    ".pyi": "python",
    ".js": "javascript",
    ".jsx": "jsx",
    ".mjs": "javascript",
    ".cjs": "javascript",
    ".ts": "typescript",
    ".tsx": "tsx",
    ".java": "java",
    ".kt": "kotlin",
    ".kts": "kotlin",
    ".scala": "scala",
    ".cs": "csharp",
    ".go": "go",
    ".rs": "rust",
    ".c": "c",
    ".h": "c-header",
    ".cc": "cpp",
    ".cpp": "cpp",
    ".cxx": "cpp",
    ".hpp": "cpp",
    ".rb": "ruby",
    ".php": "php",
    ".swift": "swift",
    ".lisp": "lisp",
    ".clj": "clojure",
    ".ex": "elixir",
    ".exs": "elixir",
    ".erl": "erlang",
    ".hs": "haskell",
    ".ml": "ocaml",
    ".lua": "lua",
    ".pl": "perl",
    ".r": "r",
    ".sql": "sql",
    ".md": "markdown",
    ".json": "json",
}
INTERPRETER_LANGUAGE = dict.fromkeys(
    ("sh", "bash", "rbash", "dash", "ksh", "mksh", "posh"), "bash",
) | {"python": "python", "emacs": "lisp"}
_PYTHON_INTERPRETER = re.compile(r"python(?:3(?:\.[0-9]+)?)?")
_INTERPRETER_VERSION = re.compile(r"[0-9]+(?:\.[0-9]+)*$")
BUILTIN_RESULT_KINDS = STANDALONE_BUILTINS
_SHEBANG_ENV = "env"
_TYPE_NAMES = {
    stat.S_IFIFO: "FIFO",
    stat.S_IFSOCK: "socket",
    stat.S_IFCHR: "character device",
    stat.S_IFBLK: "block device",
}


@dataclass(frozen=True)
class _GitFile:
    """Hold the repository-relative name and index mode returned by Git enumeration."""
    path: str
    mode: str | None

    @property
    def gitlink(self) -> bool:
        """Identify an index entry whose mode denotes a submodule commit."""
        return self.mode == "160000"


@dataclass(frozen=True)
class _HygieneResult:
    ok: bool = field(kw_only=True)
    messages: list[str]
    summary: str
    execution: str = "completed"
    argv: list[str] | None = None


class GitInspectionError(GateError):
    """Preserve the failed Git command and any subprocess result for higher-level diagnostics."""
    def __init__(self, message: str, argv: list[str], *, result: RunResult | None = None) -> None:
        super().__init__(message)
        self.argv = argv
        self.result = result


def git_argv(root: Path, *args: str) -> list[str]:
    """The one invocation policy for git commands on a candidate repository."""
    return [
        "git",
        "--no-optional-locks",
        "--no-replace-objects",
        "-c",
        f"safe.directory={root}",
        "-c",
        "core.fsmonitor=false",
        "-c",
        "diff.autoRefreshIndex=false",
        "-C",
        str(root),
        *args,
    ]


def _git_toplevel(root: Path) -> str:
    try:
        return run_git(root, ["rev-parse", "--show-toplevel"], "git rev-parse").stdout_text.strip()
    except GitInspectionError as error:
        result = error.result
        assert result is not None
        outcome = execution_outcome(result.execution)
        if not outcome.completed:
            detail = _git_failure_detail(result, (0,))
            if outcome.error:
                raise UsageError(f"{root}: cannot run git: {detail}") from error
        else:
            detail = result.stderr_text.strip() or "git rev-parse failed"
        raise UsageError(f"{root}: expected the top level of a git work tree, got {detail}") from error


def resolve_repo(value: str | None) -> Path:
    """Resolve the requested directory and require it to be the root of a Git worktree."""
    raw = Path(value) if value is not None else Path.cwd()
    try:
        root = raw.resolve(strict=True)
    except OSError as error:
        raise UsageError(
            f"{raw}: expected the top level of a git work tree, got {error}"
        ) from error
    if not root.is_dir():
        raise UsageError(
            f"{root}: expected the top level of a git work tree, got a non-directory"
        )
    top = Path(_git_toplevel(root))
    try:
        top = top.resolve(strict=True)
    except OSError:
        pass
    if top != root:
        raise UsageError(
            f"{root}: expected the top level of a git work tree, got {top}"
        )
    return root


@dataclass(frozen=True, kw_only=True)
class GitExecution:
    """Supply the environment and subprocess limits for one Git inspection."""

    env: dict[str, str] | None = None
    limits: RunLimits = RunLimits(budget_seconds=_GIT_INSPECTION_BUDGET_SECONDS, capture_limit=None)
    execute: Callable[..., RunResult] | None = None


_DEFAULT_GIT_EXECUTION = GitExecution()


def run_git(
    root: Path, args: list[str], what: str, *, expected: tuple[int, ...] = (0,),
    execution: GitExecution = _DEFAULT_GIT_EXECUTION,
) -> RunResult:
    """Run a repository-scoped Git inspection and reject unexpected exit statuses."""
    argv = git_argv(root, *args)
    launch = run if execution.execute is None else execution.execute
    result = launch(argv, env=execution.env, limits=execution.limits)
    outcome = execution_outcome(result.execution)
    if outcome.completed and result.returncode in expected:
        return result
    detail = _git_failure_detail(result, expected)
    raise GitInspectionError(f"{what} failed: {detail}", argv, result=result)


def _git_failure_detail(result: RunResult, expected: tuple[int, ...]) -> str:
    outcome = execution_outcome(result.execution)
    diagnostic = result.stderr_text.strip()
    if not outcome.completed:
        detail = result.error or f"git {result.execution}"
        return f"{detail}: {diagnostic}" if diagnostic else detail
    if diagnostic:
        statuses = " or ".join(map(str, expected))
        return f"expected exit status {statuses}, got {result.returncode}: {diagnostic}"
    return f"git exited {result.returncode}"


def git(root: Path, args: list[str], what: str, *, success: tuple[int, ...] = (0,)) -> bytes:
    """Capture the output bytes of a validated Git command, raising on an unexpected status."""
    return run_git(root, args, what, expected=success).stdout


@dataclass(frozen=True)
class DiffBase:
    """The commit a diff check judged from, and the value that named it."""

    commit: str
    source: str

    def measurement(self) -> dict[str, str]:
        """Expose the selected commit and reference used to judge changed-source checks."""
        return {"commit": self.commit, "source": self.source}

    def is_implicit_clean_head(self, root: Path) -> bool:
        """Whether a policy base names HEAD in a checkout with no pending changes."""
        if self.source != "base" or self.commit != _verified_commit(root, "HEAD")[0]:
            return False
        operation = "judged-diff clean-tree detection"
        status = git(
            root, ["status", "--porcelain", "--untracked-files=all", "--ignore-submodules=none"],
            operation,
        )
        return not status and not any(
            live.changed for live in compare_hidden_paths(root, self.commit, operation).values()
        )


def _verified_commit(root: Path, value: str) -> tuple[str | None, str]:
    """The commit VALUE names, and why it does not when it names none."""
    checked = run_git(
        root, ["rev-parse", "--verify", "--quiet", "--end-of-options", f"{value}^{{commit}}"],
        f"git rev-parse for {value!r}", expected=(0, 1),
    )
    if checked.returncode == 1:
        return None, "got no such revision"
    return checked.stdout_text.strip(), ""


@dataclass(frozen=True)
class DiffBaseOverride:
    """A run's independently resolved judged-diff override."""

    base: DiffBase | None = None
    error: ConfigError | None = None
    policy_bases: dict[str, tuple[str | None, str]] = field(default_factory=dict)
    changes: _ChangeEvidence = field(default_factory=lambda: _ChangeEvidence(), kw_only=True)

    def pin(self, root: Path, references: Iterable[str]) -> None:
        """Resolve requested comparison references before a check can move them."""
        if self.base is None and self.error is None:
            for ref in references:
                self.policy_revision(root, ref)

    def policy_revision(self, root: Path, reference: str) -> tuple[str | None, str]:
        """Resolve a policy reference once before using it to judge changes."""
        if reference not in self.policy_bases:
            self.policy_bases[reference] = _verified_commit(root, reference)
        return self.policy_bases[reference]

    def for_scope(self, root: Path, policy_base: str) -> DiffBase:
        """Return the resolved override or the policy base for a diff check."""
        if self.error is not None:
            raise self.error
        if self.base is not None:
            return self.base
        return self._policy_base(root, policy_base)

    def _policy_base(self, root: Path, policy_base: str) -> DiffBase:
        commit, problem = self.policy_revision(root, policy_base)
        if commit is None:
            raise GateError(
                f"base {policy_base!r}: expected an existing revision, {problem}"
            )
        return DiffBase(commit, "base")


def resolve_diff_base(root: Path, value: str | None = None) -> DiffBaseOverride:
    """Resolve --diff-base once, keeping a failure for each diff check."""
    if value is None:
        return DiffBaseOverride()
    if not value.strip():
        return DiffBaseOverride(
            error=ConfigError(
                f"--diff-base {value!r}: expected a commit id, "
                "got an empty value"
            )
        )
    commit, problem = _verified_commit(root, value)
    if commit is None:
        return DiffBaseOverride(
            error=ConfigError(
                f"--diff-base {value!r}: expected an existing commit, "
                f"{problem}"
            )
        )
    return DiffBaseOverride(base=DiffBase(commit, "--diff-base"))


def diff_base(
    root: Path,
    policy_base: str,
    *,
    resolved: DiffBaseOverride | None = None,
) -> DiffBase:
    """The commit a diff check judges from, once for every check that diffs.

    --diff-base names the change the caller judges: a runner's item base, a
    landing check's main commit, or CI's pushed base.  It replaces the policy
    base and never falls back to it, so an unusable value is an error.  A check
    whose scope judges the whole tree keeps its policy base.  A run passes its
    one RESOLVED value to every check, so a moving branch cannot change it.
    """
    if resolved is None:
        return DiffBaseOverride().for_scope(root, policy_base)
    return resolved.for_scope(root, policy_base)


def _staged_entries(root: Path) -> list[_GitFile]:
    """Tracked and staged index records; only these carry a git mode."""
    raw = git(
        root,
        ["ls-files", "-s", "-z"],
        "file enumeration",
    )
    entries: list[_GitFile] = []
    for token in raw.decode("utf-8", "surrogateescape").split("\0"):
        if not token:
            continue
        metadata, _separator, name = token.partition("\t")
        fields = metadata.split()
        mode = fields[0] if fields else None
        entries.append(_GitFile(name, mode))
    return entries


def split_nul(raw: bytes) -> list[str]:
    """Decode Git's NUL-delimited paths with surrogate escapes for non-UTF-8 filenames."""
    return [
        name
        for name in raw.decode("utf-8", "surrogateescape").split("\0")
        if name
    ]


def _changed_paths(root: Path, commit: str, operation: str) -> set[str]:
    """Combine committed, staged and working-tree changes while honoring hidden index flags."""
    names = set()
    options = [
        "diff", "--name-only", "--no-renames", "--no-ext-diff", "--no-textconv",
        "--ignore-submodules=none", "-z",
    ]
    for comparison in ([commit, "HEAD"], ["--cached"], []):
        names.update(split_nul(git(root, [*options, *comparison, "--"], operation)))
    names.update(path for path, live in compare_hidden_paths(root, commit, operation).items() if live.changed)
    return names


def _hidden_paths(root: Path, operation: str) -> set[str]:
    rows = split_nul(git(root, ["ls-files", "-v", "-z"], operation))
    return {row[2:] for row in rows if row[0].islower() or row[0] == "S"}


@dataclass(frozen=True)
class _LiveComparison:
    base_mode: str | None
    live_mode: str | None
    content: bytes | None
    changed: bool


def _live_comparison(
    root: Path, path: str, base: tuple[str, str] | None, operation: str,
) -> _LiveComparison:
    mode, digest = base or (None, None)
    try:
        stamp = path_stamp(root, path)
        if stamp is None:
            return _LiveComparison(mode, None, None, mode is not None)
        live_mode, content = worktree_blob(root, path, stamp[2])
        final = path_stamp(root, path)
    except (OSError, GateError) as error:
        raise GateError(f"{operation}: cannot verify live input {path!r}: {error}") from error
    if final != stamp:
        raise GateError(f"{operation}: live input {path!r} changed during inspection")
    live_digest = _worktree_digest(content, digest)
    return _LiveComparison(mode, live_mode, content, base != (live_mode, live_digest))


def _worktree_digest(content: bytes | None, expected: str | None) -> str | None:
    return _git_blob_id(content, expected) if content is not None and expected is not None else None


def compare_hidden_paths(root: Path, commit: str, operation: str) -> dict[str, _LiveComparison]:
    """Read paths masked by Git index flags and compare their live blobs with the specified commit."""
    hidden = _hidden_paths(root, operation)
    if not hidden:
        return {}
    base = {}
    for row in split_nul(git(root, ["ls-tree", "-rz", commit], operation)):
        metadata, path = row.split("\t", 1)
        if path in hidden:
            mode, _, digest = metadata.split()
            base[path] = mode, digest
    return {path: _live_comparison(root, path, base.get(path), operation) for path in sorted(hidden)}


def _live_diff_paths(root: Path, commit: str, operation: str, *, include_deleted: bool) -> list[str]:
    """Return the live changes against the judged commit, optionally retaining deletions."""
    options = ["diff", "--name-only", "--no-renames", "--no-ext-diff", "--no-textconv", "-z"]
    if not include_deleted:
        options.append("--diff-filter=ACMRTUXB")
    names = dict.fromkeys(split_nul(git(root, [*options, commit, "--"], operation)))
    for path, live in compare_hidden_paths(root, commit, operation).items():
        if live.changed and (include_deleted or live.live_mode is not None):
            names[path] = None
        else:
            names.pop(path, None)
    return list(names)


def worktree_changes(
    root: Path, commit: str, operation: str, *, resolved: DiffBaseOverride | None = None,
) -> frozenset[str]:
    """Return all committed, pending and untracked paths that may affect the run."""
    evidence = resolved.changes if resolved is not None else _ChangeEvidence()
    return evidence.paths(root, commit, operation)


def live_source_changes(
    root: Path, commit: str, *, include_untracked: bool, resolved: DiffBaseOverride | None,
) -> frozenset[str]:
    """Return live source changes against the judged commit, excluding deletions."""
    evidence = resolved.changes if resolved is not None else _ChangeEvidence()
    return evidence.live_paths(root, commit, include_untracked=include_untracked)


@dataclass(frozen=True)
class Diff:
    """What the diff adds: its paths, its added lines and its new files."""

    paths: frozenset[str]
    added: dict[str, frozenset[int]]
    whole: frozenset[str]
    base_paths: frozenset[str] = frozenset()


type _PathSample = frozenset[str] | GateError


def _path_sample(
    cache: dict[str, _PathSample], key: str, measure: Callable[[], Iterable[str]],
) -> frozenset[str]:
    if key not in cache:
        try:
            cache[key] = frozenset(measure())
        except GateError as error:
            cache[key] = error
    sample = cache[key]
    if isinstance(sample, GateError):
        raise sample
    return sample


class _CachedBaseTests(Protocol):
    """Cached base-revision suite discovery observation shared across checks."""

    errors: list[str]


class CachedCandidateTests(Protocol):
    """Cached candidate-revision suite discovery observation shared across checks."""

    @property
    def tests(self) -> Mapping[str, str]:
        ...


@dataclass
class _ChangeEvidence:
    """Pin path and added-line observations per comparison commit for the run."""

    untracked: dict[str, _PathSample] = field(default_factory=dict)
    union: dict[str, _PathSample] = field(default_factory=dict)
    live: dict[str, _PathSample] = field(default_factory=dict)
    lines: dict[str, Diff | GateError] = field(default_factory=dict)
    before: dict[str, _PathSample] = field(default_factory=dict)
    base_tests: dict[tuple[str, tuple[str, ...]], _CachedBaseTests] = field(default_factory=dict)
    candidate_tests: dict[str, CachedCandidateTests | GateError] = field(default_factory=dict)

    def _untracked(self, root: Path, operation: str) -> frozenset[str]:
        return _path_sample(self.untracked, "untracked", lambda: _untracked_files(root, operation))

    def paths(self, root: Path, commit: str, operation: str) -> frozenset[str]:
        """Return the full Git path union used to plan the run."""
        tracked = _path_sample(self.union, commit, lambda: _changed_paths(root, commit, operation))
        return tracked | self._untracked(root, operation)

    def live_paths(self, root: Path, commit: str, *, include_untracked: bool) -> frozenset[str]:
        """Return paths that differ in the live tree, excluding deletions."""
        operation = "source-character change selection"
        tracked = _path_sample(self.live, commit, lambda: _live_diff_paths(
            root, commit, operation, include_deleted=False,
        ))
        return tracked | self._untracked(root, operation) if include_untracked else tracked

    def line_changes(self, root: Path, commit: str, *, include_base_paths: bool) -> Diff:
        """Return the shared live changed lines and optional historical paths."""
        if commit not in self.lines:
            try:
                untracked = self._untracked(root, "shape untracked-file selection")
                self.lines[commit] = _read_diff_lines(root, commit, untracked)
            except GateError as error:
                self.lines[commit] = error
        lines = self.lines[commit]
        if isinstance(lines, GateError):
            raise lines
        if not include_base_paths:
            return lines
        before = _path_sample(self.before, commit, lambda: _live_diff_paths(
            root, commit, "shape base caller selection", include_deleted=True,
        ))
        return replace(lines, base_paths=before)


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


def diff_base_blob(root: Path, base: str, path: str) -> bytes:
    """Read a path's bytes from the judged commit."""
    try:
        return git(root, ["show", f"{base}:{path}"], "git show")
    except GitInspectionError as error:
        raise GateError(f"python-shape: base content for {path}: {error}") from error


def _live_added_lines(root: Path, base: str, path: str, source_bytes: bytes) -> set[int]:
    previous = diff_base_blob(root, base, path)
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


def _read_diff_lines(root: Path, base: str, untracked: frozenset[str]) -> Diff:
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
    return Diff(
        frozenset(paths) | untracked,
        {name: frozenset(lines) for name, lines in added.items()},
        untracked | new_live_paths,
    )


def diff_lines(
    root: Path, base: str, *, include_base_paths: bool = False,
    resolved: DiffBaseOverride | None = None,
) -> Diff:
    """The added line numbers of every changed path, and new whole files."""
    evidence = resolved.changes if resolved is not None else _ChangeEvidence()
    return evidence.line_changes(root, base, include_base_paths=include_base_paths)


ScopeReport = TypedDict("ScopeReport", {
    "scope": str,
    "evaluation_date": str | None,
    "base": str | None,
    "resolved_base": str | None,
    "diff_base": dict[str, str] | None,
    "policy_diff_bases": dict[str, str],
    "changed_paths": list[str] | None,
    "widening_reasons": list[str],
}, total=False)


@dataclass
class CheckScope:
    """Track the requested check scope and any evidence that causes it to widen."""
    name: str
    reference: str | None = None
    commit: str | None = None
    changed: frozenset[str] | None = None
    reason: str | None = None
    reasons: list[str] = field(default_factory=list)
    judged: DiffBaseOverride = field(default_factory=DiffBaseOverride)
    evaluation_date: str | None = None

    def report(self) -> ScopeReport:
        """Emit the requested base and effective changed-file scope for the run document."""
        return {
            "scope": self.name,
            "evaluation_date": self.evaluation_date,
            "base": self.reference,
            "resolved_base": self.commit,
            "diff_base": self.judged.base.measurement() if self.judged.base else None,
            "policy_diff_bases": {
                ref: commit for ref, (commit, _) in self.judged.policy_bases.items() if commit is not None
            },
            "changed_paths": sorted(self.changed) if self.changed is not None else None,
            "widening_reasons": ([self.reason] if self.reason else []) + self.reasons,
        }


@runtime_checkable
class _ClassSelection(Protocol):
    @property
    def classes(self) -> tuple[str, ...]:
        ...


def selection_classes(config: Config, check: CheckDef) -> list[str]:
    """Resolve the classes that assign a check, respecting an explicit selection override."""
    if check.adapter == "module_graph":
        spec = check.spec
        assert isinstance(spec, _ClassSelection)
        return sorted(spec.classes)
    return sorted(
        name
        for name, class_def in config.classes.items()
        if check.id in class_def.checks
    )


def select_files(
    config: Config,
    check: CheckDef,
    files: list[str],
    classes: dict[str, str],
) -> tuple[list[str], list[str]]:
    """Return the inventoried paths and code class names selected by a check definition."""
    names = selection_classes(config, check)
    selected = sorted(relative for relative in files if classes.get(relative) in names)
    return selected, names


def format_class_names(names: list[str]) -> str:
    """Quote selected code class names in their report order."""
    return ", ".join(names) or "none"


class CheckSelectionReport(TypedDict):
    """Expose the selected and omitted inputs of a bounded check."""
    selected: dict[str, str]
    left_out: dict[str, str]
    reason: str
    selected_count: NotRequired[int]


@dataclass
class CheckSelection:
    """Retain included and omitted paths with the reason a check has a restricted input."""
    selected: dict[str, str]
    left_out: dict[str, str]
    reason: str
    def report(self) -> CheckSelectionReport:
        """Serialize class counts and omissions for a bounded evidence record."""
        return CheckSelectionReport(
            selected=self.selected.copy(), left_out=self.left_out.copy(), reason=self.reason,
        )


def requested_scope(
    *,
    full: bool = False,
    only: list[str] | None = None,
    base: str | None = None,
    prune: bool = False,
    preflight: bool = False,
) -> CheckScope:
    """Derive the initial evaluation scope from CLI selectors and prune intent."""
    if preflight:
        return CheckScope("preflight")
    if prune:
        return CheckScope("prune")
    if full:
        return CheckScope("full")
    if only is not None:
        return CheckScope("partial", base)
    return CheckScope("targeted", base if base is not None else "main")


def resolve_scope(root: Path, scope: CheckScope, explicit_base: str | None, judged: str | None) -> None:
    """Resolve the judged commit and changed files, widening when Git evidence is incomplete."""
    scope.judged = resolve_diff_base(root, judged)
    if scope.name == "preflight":
        if scope.judged.error is not None:
            raise UsageError(str(scope.judged.error))
        if scope.judged.base is not None:
            operation = f"check: --preflight --diff-base {judged!r}: changed-file selection"
            scope.commit = scope.judged.base.commit
            try:
                scope.changed = scope.judged.changes.paths(root, scope.commit, operation)
            except GateError as error:
                raise UsageError(str(error)) from error
        return
    if scope.reference is None:
        return
    commit, problem = _verified_commit(root, scope.reference)
    if commit is None:
        _unresolved_scope(scope, explicit_base, problem)
        return
    operation = f"check: --base {scope.reference!r}: changed-file selection"
    scope.commit = _merge_base(root, commit, operation)
    if scope.commit is None:
        scope.reason = f"scope merge base unavailable for {scope.reference!r}"
        return
    scope.changed = _scope_paths(root, scope.commit, operation, scope.judged)


def _unresolved_scope(scope: CheckScope, explicit_base: str | None, problem: str) -> None:
    if explicit_base is not None:
        raise UsageError(f"check: --base {explicit_base!r}: expected an existing commit, {problem}")
    scope.reason = f"scope base unavailable: {scope.reference!r} {problem}"


def _merge_base(root: Path, commit: str, operation: str) -> str | None:
    result = run_git(root, ["merge-base", commit, "HEAD"], f"{operation}: merge-base", expected=(0, 1))
    if result.returncode == 1:
        return None
    if base := result.stdout_text.strip():
        return base
    raise GitInspectionError(f"{operation}: merge-base returned no revision", list(result.argv))


def _scope_paths(root: Path, commit: str, operation: str, resolved: DiffBaseOverride) -> frozenset[str]:
    try:
        return resolved.changes.paths(root, commit, operation)
    except GateError as error:
        raise UsageError(str(error)) from error


def _untracked_files(
    root: Path, what: str = "untracked-file selection"
) -> list[str]:
    """List repository paths outside the index while honoring standard ignore files."""
    return split_nul(
        git(
            root,
            ["ls-files", "--others", "--exclude-standard", "-z"],
            what,
        )
    )


def _untracked_entries(root: Path) -> list[_GitFile]:
    return [
        _GitFile(name, None)
        for name in _untracked_files(root, "file enumeration")
    ]


def _deleted_paths(root: Path) -> set[str]:
    raw = git(
        root,
        ["ls-files", "--deleted", "-z"],
        "deleted-file enumeration",
    )
    return {
        name
        for name in raw.decode("utf-8", "surrogateescape").split("\0")
        if name
    }


def enumerate_entries(root: Path) -> list[_GitFile]:
    """Enumerate repository entries, including gitlinks with no worktree entry.

    A gitlink names a commit rather than a file.
    """
    entries = _staged_entries(root)
    deleted = _deleted_paths(root)
    entries = [
        entry for entry in entries
        if entry.gitlink or entry.path not in deleted
    ]
    entries.extend(_untracked_entries(root))
    return sorted(entries, key=lambda entry: entry.path)


def _enumerate_files(root: Path) -> list[str]:
    return [entry.path for entry in enumerate_entries(root)]


class _EnvArguments:
    def __init__(self, arguments: str | list[str]) -> None:
        self.raw = arguments.lstrip() if isinstance(arguments, str) else ""
        self.pending = deque(arguments if isinstance(arguments, list) else ())

    def read_word(self, *, split_string: bool = False) -> str | None:
        if self.raw:
            if split_string:
                payload, self.raw = self.raw, ""
                return payload
            word, *remaining = self.raw.split(maxsplit=1)
            self.raw = remaining[0] if remaining else ""
            return word
        return self.pending.popleft() if self.pending else None


def _consume_env_option(option: str, words: _EnvArguments, path: Path | str) -> None:
    if option in ("-u", "-C"):
        words.read_word()
    elif option in ("-S", "--split-string"):
        payload = words.read_word(split_string=True) or ""
        try:
            words.pending.extendleft(reversed(shlex.split(payload)))
        except ValueError as error:
            raise GateError(f"{path}: invalid shebang env {option!r} argument: {error}") from error
    else:
        raise GateError(f"{path}: unsupported shebang env option {option!r}")


def _env_operands(arguments: str | list[str], path: Path | str) -> Iterator[str]:
    words = _EnvArguments(arguments)
    while (word := words.read_word()) is not None:
        if word == "--":
            yield from iter(words.read_word, None)
            return
        name, separator, _ = word.partition("=")
        if name + separator in ("-i", "--ignore-environment", "-", "--unset=", "--chdir="):
            continue
        if word.startswith("-"):
            _consume_env_option(word, words, path)
        else:
            yield word


def _env_interpreter(arguments: str | list[str], path: Path | str = "<shebang>") -> str | None:
    for word in _env_operands(arguments, path):
        if "=" not in word:
            return PurePosixPath(word).name
    return None


def shebang_interpreter(first_line: str, path: Path | str = "<shebang>") -> str | None:
    """Extract the interpreter executable from a bounded script header."""
    if not first_line.startswith("#!"):
        return None
    words = first_line[2:].split(maxsplit=1)
    if not words:
        return None
    name = PurePosixPath(words[0]).name
    if name != _SHEBANG_ENV:
        return name
    return _env_interpreter(words[1] if len(words) == 2 else "", path)


def type_name(mode: int) -> str | None:
    """Describe a filesystem mode in a diagnostic for unsupported entries."""
    return _TYPE_NAMES.get(stat.S_IFMT(mode))


def _entry_type(path: Path) -> str | None:
    return type_name(path.lstat().st_mode)


def _shebang_line(path: Path) -> str:
    with path.open("rb") as stream:
        return bounded_shebang(stream.read(SHEBANG_LIMIT))


def bounded_shebang(content: bytes) -> str:
    """Extract a complete interpreter line within the byte limit used by inventory."""
    return content[:SHEBANG_LIMIT].decode("utf-8", "replace").split("\n", 1)[0]


def _python_shebang(first_line: str, path: Path | str) -> bool:
    interpreter = shebang_interpreter(first_line, path)
    return interpreter is not None and _PYTHON_INTERPRETER.fullmatch(interpreter) is not None


def is_python_blob(relative: str, content: bytes) -> bool:
    """Classify a regular Git blob by the same suffix and shebang as the worktree."""
    return relative.endswith(PYTHON_SUFFIX) or _python_shebang(bounded_shebang(content), relative)


def is_python_program(root: Path, relative: str) -> bool:
    """Classify a path by suffix or an eligible Python interpreter directive."""
    if relative.endswith(PYTHON_SUFFIX):
        return True
    path = root / relative
    try:
        return stat.S_ISREG(path.lstat().st_mode) and _python_shebang(_shebang_line(path), path)
    except OSError as error:
        raise GateError(f"cannot read shebang of {relative}: {error}") from error


def parent_fd(root: Path, relative: str) -> int:
    """Open a path's parent relative to the checkout without following directory symlinks."""
    descriptor = os.open(root, os.O_RDONLY | os.O_DIRECTORY)
    try:
        for part in PurePosixPath(relative).parts[:-1]:
            following = os.open(
                part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=descriptor
            )
            os.close(descriptor)
            descriptor = following
        return descriptor
    except OSError:
        os.close(descriptor)
        raise


def read_utf8(root: Path, relative: str) -> str:
    """Decode a source file as UTF-8 and name it in any read failure."""
    try:
        return (root / relative).read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as error:
        raise GateError(f"cannot read {relative}: {error}") from error


def _read_regular_at(parent: int, name: str, *, nonregular: str) -> bytes:
    handle = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent)
    with os.fdopen(handle, "rb") as stream:
        if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
            raise GateError(nonregular)
        return stream.read()


def read_regular(root: Path, relative: str) -> bytes | None:
    """Read bytes from a regular repository entry while rejecting unsafe substitutions."""
    parent = -1
    try:
        parent = parent_fd(root, relative)
        name = PurePosixPath(relative).name
        if not stat.S_ISREG(os.stat(name, dir_fd=parent, follow_symlinks=False).st_mode):
            return None
        return _read_regular_at(parent, name, nonregular=f"cannot scan {relative}: expected a regular file")
    except OSError as error:
        raise GateError(f"cannot scan {relative}: {error}") from error
    finally:
        if parent >= 0:
            os.close(parent)


def replace_measured_file(root: Path, relative: str, raw: bytes, expected: str) -> bool:
    """Replace an unchanged regular input via its open parent, preserving a byte no-op."""
    try:
        parent = parent_fd(root, relative)
        try:
            name = PurePosixPath(relative).name
            nonregular = f"{name}: expected a regular baseline"
            prior = _read_regular_at(parent, name, nonregular=nonregular)
            if hashlib.sha256(prior).hexdigest() != expected:
                raise GateError(f"{name}: baseline changed after measurement")
            if prior == raw:
                return False
            temporary = f".{name}.{os.urandom(12).hex()}"
            handle = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600, dir_fd=parent)
            try:
                with os.fdopen(handle, "wb") as stream:
                    stream.write(raw)
                if _read_regular_at(parent, name, nonregular=nonregular) != prior:
                    raise GateError(f"{name}: baseline changed before replacement")
                os.replace(temporary, name, src_dir_fd=parent, dst_dir_fd=parent)
            except BaseException:
                with suppress(OSError):
                    os.unlink(temporary, dir_fd=parent)
                raise
            return True
        finally:
            os.close(parent)
    except OSError as error:
        raise GateError(f"{relative}: cannot replace measured file: {error}") from error


def _stat_stamp(info: os.stat_result) -> tuple[int, ...]:
    return (info.st_dev, info.st_ino, info.st_mode, info.st_size, info.st_mtime_ns, info.st_ctime_ns)


def path_stamp(root: Path, relative: str) -> tuple[int, ...] | None:
    """Capture file identity and stat metadata for later evidence freshness comparisons."""
    try:
        parent = parent_fd(root, relative)
        try:
            info = os.stat(PurePosixPath(relative).name, dir_fd=parent, follow_symlinks=False)
        finally:
            os.close(parent)
    except (FileNotFoundError, NotADirectoryError):
        return None
    return _stat_stamp(info)


def _read_link(root: Path, relative: str) -> bytes:
    parent = parent_fd(root, relative)
    try:
        return os.readlink(os.fsencode(PurePosixPath(relative).name), dir_fd=parent)
    finally:
        os.close(parent)


def worktree_blob(root: Path, path: str, mode: int) -> tuple[str | None, bytes | None]:
    """Compute the Git blob identity of a live regular file or link using its index mode."""
    if stat.S_ISLNK(mode):
        return "120000", _read_link(root, path)
    if not stat.S_ISREG(mode):
        return None, None
    git_mode = "100755" if mode & stat.S_IXUSR else "100644"
    return git_mode, read_regular(root, path)


def _git_blob_id(content: bytes, expected: str) -> str:
    algorithm = "sha1" if len(expected) == 40 else "sha256"
    return hashlib.new(algorithm, f"blob {len(content)}\0".encode() + content).hexdigest()


@dataclass(frozen=True)
class _SourceClassification:
    code: bool = field(kw_only=True)
    language: str | None
    deferred: bool = field(default=False, kw_only=True)


def _matches_patterns(value: str, patterns: tuple[str, ...]) -> bool:
    return any(fnmatch.fnmatchcase(value, pattern) for pattern in patterns)


def _configured_shebang_language(path: Path, patterns: tuple[str, ...]) -> str | None:
    name = shebang_interpreter(_shebang_line(path), path) or ""
    interpreter = _INTERPRETER_VERSION.sub("", name)
    if _matches_patterns(interpreter, patterns):
        return INTERPRETER_LANGUAGE.get(interpreter)
    return None


def _classify_link(
    path: Path, patterns: tuple[str, ...], *, code_by_path: bool, selected: bool,
) -> _SourceClassification:
    if not selected:
        return _SourceClassification(None, code=code_by_path, deferred=True)
    if path.is_file() and _configured_shebang_language(path, patterns) == "python":
        return _SourceClassification("python", code=code_by_path)
    return _SourceClassification(None, code=code_by_path)


class _SourcePolicy(Protocol):
    @property
    def code_patterns(self) -> tuple[str, ...]:
        ...

    @property
    def code_shebangs(self) -> tuple[str, ...]:
        ...


def source_language(
    path: Path, relative: str, config: _SourcePolicy, *, selected: bool = True,
) -> _SourceClassification:
    """Classify a file by its configured interpreter first and its suffix second."""
    suffix = SOURCE_LANGUAGE_BY_SUFFIX.get(path.suffix.lower())
    code_by_path = _matches_patterns(relative, config.code_patterns)
    fallback = _SourceClassification(suffix, code=code_by_path)
    patterns = config.code_shebangs
    if not patterns:
        return fallback
    mode = path.lstat().st_mode
    if stat.S_ISREG(mode):
        language = _configured_shebang_language(path, patterns)
        return fallback if language is None else _SourceClassification(language, code=True)
    if suffix is None and stat.S_ISLNK(mode):
        return _classify_link(path, patterns, code_by_path=code_by_path, selected=selected)
    return fallback


class InventoryClasses(dict[str, str]):
    """Inventory classes and the source languages decided alongside them."""

    def __init__(
        self, classes: dict[str, str], sources: dict[str, _SourceClassification], tracked: set[str],
        *, gitlinks: set[str],
    ) -> None:
        super().__init__(classes)
        self.gitlinks = gitlinks
        self.code_paths = frozenset(path for path, source in sources.items() if source.code)
        self.tracked_code_paths = self.code_paths & tracked
        self.languages: dict[str, str | None] = {}
        self.deferred_links: set[str] = set()
        for path, source in sources.items():
            if source.deferred:
                self.deferred_links.add(path)
            else:
                self.languages[path] = source.language


def _selected_language(root: Path, path: str, config: Config) -> str | None:
    try:
        return source_language(root / path, path, config).language
    except OSError as error:
        raise GateError(f"cannot read shebang of {path}: {error}") from error


class MeasurementUnavailableError(UnsupportedError):
    """The selected language has no driver for a requested measurement."""


def partition_languages(sources: Mapping[str, str | None]) -> dict[str | None, list[str]]:
    """Group source paths by their detected language while retaining unclassified inputs."""
    groups: dict[str | None, list[str]] = {}
    for path, language in sources.items():
        groups.setdefault(language, []).append(path)
    return groups


def source_languages(
    root: Path, paths: list[str], config: Config, classes: dict[str, str],
) -> dict[str, str | None]:
    """Return recorded languages, resolving deferred links among selected paths."""
    if not isinstance(classes, InventoryClasses):
        return {path: _selected_language(root, path, config) for path in paths}
    for path in sorted(classes.deferred_links.intersection(paths)):
        classes.languages[path] = _selected_language(root, path, config)
        classes.deferred_links.remove(path)
    return {path: classes.languages.get(path) for path in paths}


def _reject_special_files(
    root: Path, entries: list[_GitFile]
) -> tuple[list[_GitFile], list[str]]:
    kept: list[_GitFile] = []
    violations: list[str] = []
    for entry in entries:
        if entry.gitlink:
            kept.append(entry)
            continue
        try:
            kind = _entry_type(root / entry.path)
        except OSError as error:
            violations.append(f"{entry.path}: cannot inspect: {error}")
            continue
        if kind is not None:
            violations.append(
                f"{entry.path}: unsupported file type {kind} "
                "(expected a regular file or symlink)"
            )
            continue
        kept.append(entry)
    return kept, violations


def _known_names(names: Iterable[str]) -> str:
    return ", ".join(names) or "none"


_FILE_HIT_MESSAGES = {
    0: "{relative}: unclassified (no rule matches)",
    1: None,
    2: "{relative}: matches {count} rules ({patterns})",
}

_RULE_CHECKS = (
    (
        lambda rule, config: not rule.pattern,
        "rule[{index}]: empty pattern (expected a non-empty pattern)",
    ),
    (
        lambda rule, config: not rule.reason.strip(),
        "rule[{index}] (pattern {pattern}): empty reason "
        "(expected a non-empty reason)",
    ),
    (
        lambda rule, config: rule.class_name not in config.classes,
        "rule[{index}] (pattern {pattern}): unknown class {class_name} "
        "(known classes: {known_classes})",
    ),
)


def matching_rules(relative: str, rules: tuple[Rule, ...]) -> list[tuple[int, Rule]]:
    """Return inventory rules whose path patterns select the repository-relative name."""
    return [
        (index, rule) for index, rule in enumerate(rules)
        if fnmatch.fnmatchcase(relative, rule.pattern)
    ]


@dataclass
class _InventoryValidator:
    root: Path
    config: Config
    entries: list[_GitFile]
    violations: list[str]
    matched: list[int]
    classes: dict[str, str]
    gitlinks: set[str]
    sources: dict[str, _SourceClassification] = field(default_factory=dict)

    def validate(self) -> tuple[list[str], InventoryClasses, list[str]]:
        files = [entry.path for entry in self.entries]
        self._check_classes()
        self._check_rules()
        self._classify_files()
        modules = self.config.module_dirs
        if modules is not None:
            self._check_module_placement(set(files) - self.gitlinks, modules)
            self.violations.extend(_unused_module_violations(self.entries, self.gitlinks, modules))
        self.violations.extend(_unused_rule_violations(self.config.rules, self.matched))
        classes = InventoryClasses(
            self.classes, self.sources, _tracked_paths(self.entries), gitlinks=self.gitlinks,
        )
        return files, classes, self.violations

    def _check_classes(self) -> None:
        known = _known_names(self.config.checks)
        for name, class_def in self.config.classes.items():
            for check_id in class_def.checks:
                if check_id not in self.config.checks:
                    self.violations.append(
                        f"classes.{name}: unknown check {check_id!r} "
                        f"(known checks: {known})"
                    )
            if class_def.code and not class_def.checks:
                self.violations.append(
                    f"classes.{name}: code class lists no check "
                    "(expected at least one check id)"
                )

    def _check_rules(self) -> None:
        known = _known_names(sorted(self.config.classes))
        for rule, (invalid, message) in product(
            self.config.rules, _RULE_CHECKS
        ):
            if invalid(rule, self.config):
                self.violations.append(
                    message.format(
                        index=rule.index,
                        pattern=repr(rule.pattern),
                        class_name=repr(rule.class_name),
                        known_classes=known,
                    )
                )

    def _classify_files(self) -> None:
        for entry in self.entries:
            indices = [index for index, _ in matching_rules(entry.path, self.config.rules)]
            for index in indices:
                self.matched[index] += 1
            patterns = ", ".join(repr(self.config.rules[index].pattern) for index in indices)
            message = _FILE_HIT_MESSAGES[min(len(indices), 2)]
            if message is not None:
                self.violations.append(message.format(
                    relative=entry.path, count=len(indices), patterns=patterns,
                ))
                continue
            self._classify(entry, self.config.rules[indices[0]])

    def _classify(self, entry: _GitFile, rule: Rule) -> None:
        relative = entry.path
        class_def = self.config.classes.get(rule.class_name)
        if class_def is None:
            return
        self.classes[relative] = rule.class_name
        if relative in self.gitlinks:
            return
        source = self._record_source(relative)
        if source is not None and source.code and not class_def.code:
            self.violations.append(
                f"{relative}: code file classified as {rule.class_name!r} "
                f"(rule {rule.pattern!r})"
            )

    def _record_source(self, relative: str) -> _SourceClassification | None:
        try:
            source = source_language(self.root / relative, relative, self.config, selected=False)
        except OSError as error:
            self.violations.append(f"{relative}: cannot read shebang: {error}")
            return None
        self.sources[relative] = source
        return source

    def _check_module_placement(self, paths: set[str], modules: tuple[str, ...]) -> None:
        declared = _known_names(map(repr, modules))
        for relative in _outside_module_paths(paths, modules):
            if relative not in self.classes:
                self._record_source(relative)
            source = self.sources.get(relative)
            if source is not None and source.code:
                self.violations.append(
                    f"{relative}: code file outside declared module directories ({declared})"
                )


def _outside_module_paths(paths: set[str], modules: tuple[str, ...]) -> list[str]:
    prefixes = tuple(f"{module}/" for module in modules)
    return [path for path in sorted(paths) if not path.startswith(prefixes)]


def _tracked_paths(entries: list[_GitFile]) -> set[str]:
    return {entry.path for entry in entries if entry.mode is not None}


def _unused_rule_violations(rules: tuple[Rule, ...], matched: list[int]) -> list[str]:
    return [
        f"rule[{rule.index}] (pattern {rule.pattern!r}): matches no file"
        for rule, hits in zip(rules, matched, strict=True)
        if hits == 0
    ]


def _unused_module_violations(
    entries: list[_GitFile], gitlinks: set[str], modules: tuple[str, ...]
) -> list[str]:
    tracked = _tracked_paths(entries) - gitlinks
    return [
        f"module_dirs: unused module directory {module!r} (contains no tracked file)"
        for module in modules
        if not any(path.startswith(f"{module}/") for path in tracked)
    ]


def validate_inventory(
    root: Path, config: Config
) -> tuple[list[str], InventoryClasses, list[str]]:
    """Enumerate and classify repository paths, returning policy violations and class counts."""
    entries, violations = _reject_special_files(
        root, enumerate_entries(root)
    )
    return _InventoryValidator(
        root,
        config,
        entries,
        violations,
        [0] * len(config.rules),
        {},
        {entry.path for entry in entries if entry.gitlink},
    ).validate()


@dataclass(frozen=True)
class _InventoryOutcome:
    status: int
    stream: str
    templates: tuple[str, ...]
    lines_key: str = ""


_INVENTORY_OUTCOMES = {
    "unknown_class": _InventoryOutcome(
        2,
        "stderr",
        (
            "inventory: unknown class {value}; "
            "known classes: {known}",
        ),
    ),
    "error": _InventoryOutcome(
        1, "stderr", ("inventory: {value}",)
    ),
    "violations": _InventoryOutcome(
        1, "stderr", (), "violations_lines"
    ),
    "listing": _InventoryOutcome(0, "stdout", (), "listing_lines"),
    "summary": _InventoryOutcome(
        0,
        "stdout",
        ("inventory: {files} files match {rules} rules",),
    ),
}


_INVENTORY_ERROR = next(kind for kind in _INVENTORY_OUTCOMES if execution_outcome(kind).error)


def _inventory_lines(
    kind: str, values: dict[str, str | int | list[str] | GateError],
) -> tuple[int, str, tuple[str, ...]]:
    outcome = _INVENTORY_OUTCOMES[kind]
    lines = values.get(outcome.lines_key)
    rendered = tuple(lines) if isinstance(lines, list) and lines else tuple(
        template.format(**values) for template in outcome.templates
    )
    return outcome.status, outcome.stream, rendered


def _inventory_kind(
    *, unknown: bool, violations: list[str], listing: bool
) -> str:
    if unknown:
        return "unknown_class"
    if violations:
        return "violations"
    if listing:
        return "listing"
    return "summary"


def _inventory_outcome(
    files: list[str],
    classes: dict[str, str],
    violations: list[str],
    config: Config,
    list_class: str | None,
) -> tuple[int, str, tuple[str, ...]]:
    unknown = list_class not in (None, *config.classes)
    violations_lines = [
        f"inventory: {violation}" for violation in violations
    ]
    listing_lines = [
        relative
        for relative in sorted(classes)
        if classes[relative] == list_class
    ]
    kind = _inventory_kind(
        unknown=unknown, violations=violations, listing=list_class is not None
    )
    return _inventory_lines(
        kind,
        {
            "files": len(files),
            "rules": len(config.rules),
            "value": repr(list_class),
            "known": _known_names(sorted(config.classes)),
            "violations_lines": violations_lines,
            "listing_lines": listing_lines,
        },
    )


def command_inventory(
    root: Path, config: Config, list_class: str | None = None
) -> int:
    """Print inventory results or the selected class's paths and return the CLI status."""
    if list_class is not None and list_class not in config.classes:
        status, stream, lines = _inventory_outcome(
            [], {}, [], config, list_class
        )
    else:
        try:
            files, classes, violations = validate_inventory(root, config)
        except GateError as error:
            status, stream, lines = _inventory_lines(
                "error", {"value": error}
            )
        else:
            status, stream, lines = _inventory_outcome(
                files, classes, violations, config, list_class
            )
    for line in lines:
        print(line, file=getattr(sys, stream))
    return status


def _ignored_tracked_files(root: Path) -> list[str]:
    raw = git(
        root,
        ["ls-files", "-z", "-c", "-i", "--exclude-standard"],
        "ignored-file enumeration",
    )
    return [
        name
        for name in raw.decode("utf-8", "surrogateescape").split("\0")
        if name
    ]


def _size_violation(root: Path, relative: str, max_bytes: int) -> str | None:
    try:
        info = (root / relative).lstat()
    except OSError as error:
        return f"hygiene: {relative}: cannot measure size: {error}"
    kind = type_name(info.st_mode)
    if kind is not None:
        return f"hygiene: {relative}: unsupported file type {kind} (expected a regular file or symlink)"
    if info.st_size > max_bytes:
        return f"hygiene: {relative}: {info.st_size} bytes exceeds max_bytes {max_bytes}"
    return None


def _size_violations(root: Path, entries: list[_GitFile], max_bytes: int) -> list[str]:
    violations = []
    for entry in entries:
        if not entry.gitlink:
            problem = _size_violation(root, entry.path, max_bytes)
            if problem is not None:
                violations.append(problem)
    return violations


def _publication_violations(ignored: list[str], config: Config) -> list[str]:
    patterns = tuple(tree.pattern for tree in config.publication_trees)
    return [
        f"hygiene: tracked file matches ignore rules: {path}"
        for path in ignored if not _matches_patterns(path, patterns)
    ]


def _forbidden_path_violations(entries: list[_GitFile], patterns: tuple[str, ...]) -> list[str]:
    return [
        f"hygiene: forbidden artifact path: {entry.path}"
        for entry in entries if _matches_patterns(entry.path, patterns)
    ]


def hygiene_result(root: Path, config: Config) -> _HygieneResult:
    """Check path types, publication allowances and file sizes against repository policy."""
    try:
        ignored = _ignored_tracked_files(root)
        entries = enumerate_entries(root)
    except GateError as error:
        return _HygieneResult(
            [f"hygiene: {error}"],
            "",
            ok=False,
            execution=_INVENTORY_ERROR,
            argv=error.argv if isinstance(error, GitInspectionError) else None,
        )
    unexpected = _publication_violations(ignored, config)
    if unexpected:
        return _HygieneResult(unexpected, "", ok=False)
    violations = _size_violations(root, entries, config.max_bytes)
    violations.extend(_forbidden_path_violations(entries, config.forbidden_paths))
    if violations:
        return _HygieneResult(violations, "", ok=False)
    return _HygieneResult(
        [],
        f"hygiene: {len(entries)} files within {config.max_bytes} bytes",
        ok=True,
    )


def command_hygiene(root: Path, config: Config) -> int:
    """Print filesystem policy violations and return the built-in check's process status."""
    result = hygiene_result(root, config)
    for message in result.messages:
        print(message, file=sys.stderr)
    if result.ok:
        print(result.summary)
    return 0 if result.ok else 1
