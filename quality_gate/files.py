"""Repository resolution, file enumeration, inventory and hygiene.

BUILTIN_RESULT_KINDS is the shared set of results reported on every
check run. The runner, decision rule and command dispatch all read it.
"""
from __future__ import annotations

import contextlib
import fnmatch
import hashlib
import os
import re
import shlex
import stat
import sys
from collections import deque
from collections.abc import Callable, Iterable, Iterator, Mapping, Sequence
from contextvars import ContextVar
from dataclasses import dataclass, field
from itertools import product
from pathlib import Path, PurePath, PurePosixPath
from typing import Final, NamedTuple, NotRequired, Protocol, TypedDict, runtime_checkable

from .policy import (
    ADAPTER_FIELD,
    HYGIENE,
    INVENTORY,
    RULE_FIELD,
    STANDALONE_BUILTINS,
    Allowance,
    CheckDef,
    ClassDef,
    Config,
    ConfigError,
    GateError,
    PolicyAdapter,
    RawTable,
    Rule,
    UnsupportedError,
    UsageError,
    evidence_languages,
    ordered_allowances,
    ruff_settings,
)
from .runner import RunLimits, RunResult, execution_outcome
from .runner import run as run

type DriverRegistry = Mapping[str, object]


@runtime_checkable
class _RuffSpec(Protocol):
    """Expose the Ruff configuration path a lint check owns."""

    @property
    def ruff_path(self) -> str:
        ...


PYTHON_SUFFIX = ".py"
ELISP_SUFFIX = ".el"
SHEBANG_LIMIT = 4096
_GIT_INSPECTION_BUDGET_SECONDS = 600

_UNSUPPORTED_FILE: Final = "unsupported-file"
UNREADABLE_FILE: Final = "unreadable-file"
_EMPTY_PATTERN: Final = "empty-pattern"
_EMPTY_REASON: Final = "empty-reason"
_UNKNOWN_CLASS: Final = "unknown-class"
_UNCLASSIFIED_FILE: Final = "unclassified-file"
_AMBIGUOUS_FILE: Final = "ambiguous-file"
_MISCLASSIFIED_CODE: Final = "misclassified-code"
_MISPLACED_CODE: Final = "misplaced-code"
_UNUSED_DIRECTORY: Final = "unused-module-directory"
_UNUSED_RULE: Final = "unused-rule"
_IGNORED_FILE: Final = "ignored-file"
_OVERSIZED_FILE: Final = "oversized-file"
_FORBIDDEN_PATH: Final = "forbidden-path"
INVENTORY_RULES: Final = (
    _UNSUPPORTED_FILE, UNREADABLE_FILE, _EMPTY_PATTERN, _EMPTY_REASON, _UNKNOWN_CLASS, _UNCLASSIFIED_FILE,
    _AMBIGUOUS_FILE, _MISCLASSIFIED_CODE, _MISPLACED_CODE, _UNUSED_DIRECTORY, _UNUSED_RULE,
)
HYGIENE_RULES: Final = (
    _IGNORED_FILE, UNREADABLE_FILE, _UNSUPPORTED_FILE, _OVERSIZED_FILE, _FORBIDDEN_PATH,
)
CLASSIFICATION_KIND: Final = "classification"
UNKNOWN_CHECK_KIND: Final = "unknown-check"


class Violation(NamedTuple):
    """Report one broken inventory or hygiene rule under its catalog id."""
    rule: str
    subject: str
    message: str

    def __str__(self) -> str:
        return f"{self.rule}: {self.message}"


def inventory_violation(rule: str, subject: str, message: str) -> Violation:
    """Name SUBJECT, a path or policy key, as breaking an inventory RULE."""
    return Violation(f"{INVENTORY}/{rule}", subject, message)


def _hygiene_violation(rule: str, path: str, message: str) -> Violation:
    return Violation(f"{HYGIENE}/{rule}", path, message)
_WORKLIST_HISTORY_BUDGET_SECONDS = 60.0
MAKE = "make"
TOML = "toml"
YAML = "yaml"
SOURCE_LANGUAGE_BY_NAME = {
    "makefile": MAKE,
    "gnumakefile": MAKE,
}
SOURCE_LANGUAGE_BY_SUFFIX = {
    PYTHON_SUFFIX: "python",
    ".sh": "bash",
    ".bash": "bash",
    ".el": "lisp",
    ".pyi": "python",
    ".pyw": "python",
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
    ".mk": MAKE,
    ".toml": TOML,
    ".yaml": YAML,
    ".yml": YAML,
}
INTERPRETER_LANGUAGE = dict.fromkeys(
    ("sh", "bash", "rbash", "dash", "ksh", "mksh", "posh"), "bash",
) | {"python": "python", "emacs": "lisp"}
_INTERPRETER_VERSION = re.compile(r"[0-9]+(?:\.[0-9]+)*$")
DATA_LANGUAGES = frozenset({"markdown", "json", TOML, YAML, MAKE})


def _is_programming_language(language: str | None) -> bool:
    """Report whether a detected language is a programming language rather than data."""
    return language is not None and language not in DATA_LANGUAGES


def _path_language(path: PurePosixPath | Path) -> str | None:
    """Return the language a path's basename or suffix names, without reading the file."""
    name = path.name.lower()
    return SOURCE_LANGUAGE_BY_NAME.get(name, SOURCE_LANGUAGE_BY_SUFFIX.get(path.suffix.lower()))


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
    violations: list[Violation]
    summary: str
    error: GateError | None = None

    @property
    def messages(self) -> list[str]:
        """Give the printed line of each violation, or of the error that stopped the check."""
        lines = [str(row) for row in self.violations] if self.error is None else [str(self.error)]
        return [f"{HYGIENE}: {line}" for line in lines]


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
    except OSError as error:
        raise UsageError(
            f"{root}: expected the top level of a git work tree, got {top}"
        ) from error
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


def worklist_file_churn(root: Path, file: str, revision: str | None = None) -> int | None:
    """Count complete rename-following Git history for one literal path."""
    command = f"git --literal-pathspecs log --follow --format=%H -- {file}"
    result = run_git(
        root, ["--literal-pathspecs", "log", "--follow", "--format=%H",
               *([revision] if revision else []), "--", file], command,
        execution=GitExecution(
            limits=RunLimits(budget_seconds=_WORKLIST_HISTORY_BUDGET_SECONDS, capture_limit=None),
        ),
    )
    if result.output_truncated:
        raise GateError(f"{command}: expected complete output, got truncated output")
    return len(result.stdout_text.splitlines()) or None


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


def changed_paths(root: Path, commit: str, operation: str) -> set[str]:
    """Combine committed, staged and working-tree changes while honoring hidden index flags."""
    names = set()
    options = ["diff", "--name-only", "--no-renames", "--no-ext-diff", "--no-textconv", "-z"]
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


def live_diff_paths(root: Path, commit: str, operation: str, *, include_deleted: bool) -> list[str]:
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


ScopeReport = TypedDict("ScopeReport", {
    "scope": str,
    "base": str | None,
    "resolved_base": str | None,
    "diff_base": dict[str, str] | None,
    "policy_diff_bases": dict[str, str],
    "changed_paths": list[str] | None,
    "widening_reasons": list[str],
}, total=False)


FULL_SCOPE = "full"
PARTIAL_SCOPE = "partial"
TARGETED_SCOPE = "targeted"
PREFLIGHT_SCOPE = "preflight"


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

    def report(self) -> ScopeReport:
        """Emit the requested base and effective changed-file scope for the run document."""
        return {
            "scope": self.name,
            "base": self.reference,
            "resolved_base": self.commit,
            "diff_base": self.judged.base.measurement() if self.judged.base else None,
            "policy_diff_bases": {
                ref: commit for ref, (commit, _) in self.judged.policy_bases.items() if commit is not None
            },
            "changed_paths": sorted(self.changed) if self.changed is not None else None,
            "widening_reasons": ([self.reason] if self.reason else []) + self.reasons,
        }


def _judges_kind(descriptor: PolicyAdapter | None, *, test: bool, code: bool) -> bool:
    """Report whether an adapter judges files of a test and code kind."""
    if descriptor is None:
        return True
    return (descriptor.judges_tests or not test) and (descriptor.judges_non_code or code)


def _held_kinds(name: str, class_def: ClassDef, classes: Mapping[str, str] | None) -> set[bool]:
    """Tell whether a class holds code, other files or both; an empty class counts as its declared kind."""
    if not isinstance(classes, InventoryClasses):
        return {class_def.code}
    held = {path in classes.code_paths for path, owner in classes.items() if owner == name}
    return held or {class_def.code}


def selection_classes(
    config: Config, check: CheckDef, classes: Mapping[str, str] | None = None,
) -> list[str]:
    """Return the classes whose file kinds a check's adapter judges, narrowed by its classes key."""
    return sorted(
        name for name, class_def in config.classes.items()
        if (check.classes is None or name in check.classes) and any(
            _judges_kind(check.descriptor, test=class_def.test, code=code)
            for code in _held_kinds(name, class_def, classes)
        )
    )


def _inventory_code_selection(files: list[str], classes: dict[str, str]) -> tuple[list[str], list[str]]:
    """Return every inventory code file among FILES, and the classes holding them."""
    assert isinstance(classes, InventoryClasses)
    selected = sorted(classes.code_paths.intersection(files))
    return selected, sorted({classes[path] for path in selected})


def _bound_language_selected(config: Config, check: CheckDef, language: str | None) -> bool:
    """Report whether a file's language is one the check's evidence is bound to."""
    bound = evidence_languages(config, check)
    return not bound or language in bound


def _driver_supported(check: CheckDef, language: str | None, drivers: DriverRegistry | None) -> bool:
    """Report whether a known language provides the driver a check's profile rule requires."""
    descriptor = check.descriptor
    if drivers is None or descriptor is None:
        return True
    rule = descriptor.profile_rule
    if rule.repository_wide or rule.driver is None:
        return True
    return language is not None and rule.supports(language, drivers)


def _language_selected(
    config: Config, check: CheckDef, path: str, classes: dict[str, str], drivers: DriverRegistry | None,
) -> bool:
    """Report whether a file's recorded language satisfies the check's binding and driver rule."""
    if not isinstance(classes, InventoryClasses) or path not in classes.languages:
        return True
    language = classes.languages[path]
    return _bound_language_selected(config, check, language) and _driver_supported(check, language, drivers)


def _file_selected(
    config: Config, check: CheckDef, path: str, classes: dict[str, str],
    drivers: DriverRegistry | None,
) -> bool:
    """Report whether one file passes a check's narrowing, kind, language binding and driver rule."""
    name = classes.get(path, "")
    class_def = config.classes.get(name)
    if class_def is None or (check.classes is not None and name not in check.classes):
        return False
    code = path in classes.code_paths if isinstance(classes, InventoryClasses) else class_def.code
    return (
        _judges_kind(check.descriptor, test=class_def.test, code=code)
        and _language_selected(config, check, path, classes, drivers)
    )


def select_files(
    config: Config,
    check: CheckDef,
    files: list[str],
    classes: dict[str, str],
    drivers: DriverRegistry | None = None,
) -> tuple[list[str], list[str]]:
    """Return the inventoried paths and selected class names for a check definition."""
    descriptor = check.descriptor
    if descriptor is not None and descriptor.selects_inventory_code:
        return _inventory_code_selection(files, classes)
    names = selection_classes(config, check, classes)
    selected = sorted(
        path for path in files if _file_selected(config, check, path, classes, drivers)
    )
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
    preflight: bool = False,
) -> CheckScope:
    """Derive the initial evaluation scope from CLI selectors."""
    if preflight:
        return CheckScope(PREFLIGHT_SCOPE)
    if full:
        return CheckScope(FULL_SCOPE)
    if only is not None:
        return CheckScope(PARTIAL_SCOPE, base)
    return CheckScope(TARGETED_SCOPE, base if base is not None else "main")


def resolve_scope(root: Path, scope: CheckScope, explicit_base: str | None, judged: str | None) -> None:
    """Resolve the judged commit and changed files, widening when Git evidence is incomplete."""
    scope.judged = resolve_diff_base(root, judged)
    if scope.name == PREFLIGHT_SCOPE:
        _resolve_preflight_scope(root, scope, judged)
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
    scope.changed = _scope_paths(root, scope.commit, operation)


def _resolve_preflight_scope(root: Path, scope: CheckScope, judged: str | None) -> None:
    base = scope.judged.base
    if base is None:
        raise UsageError(str(scope.judged.error))
    scope.commit = base.commit
    operation = f"check: --preflight --diff-base {judged!r}: changed-file selection"
    scope.changed = _scope_paths(root, base.commit, operation)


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


def _scope_paths(root: Path, commit: str, operation: str) -> frozenset[str]:
    try:
        names = changed_paths(root, commit, operation)
        return frozenset(names).union(untracked_files(root, operation))
    except GateError as error:
        raise UsageError(str(error)) from error


def untracked_files(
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
        for name in untracked_files(root, "file enumeration")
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


def _consume_env_option(option: str, words: _EnvArguments, path: PurePath | str) -> None:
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


def _env_operands(arguments: str | list[str], path: PurePath | str) -> Iterator[str]:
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


def _env_interpreter(arguments: str | list[str], path: PurePath | str = "<shebang>") -> str | None:
    for word in _env_operands(arguments, path):
        if "=" not in word:
            return PurePosixPath(word).name
    return None


def _shebang_interpreter(first_line: str, path: PurePath | str = "<shebang>") -> str | None:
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


class _InputError(UsageError):
    """A file the gate reads cannot be read safely or completely."""


_FAILED_READS: ContextVar[list[str] | None] = ContextVar("failed_reads", default=None)


def failed_reads() -> list[str]:
    """Return the current run's record of files that opened and then failed to read."""
    recorded = _FAILED_READS.get()
    return recorded if recorded is not None else []


def require_complete_reads() -> None:
    """Refuse to publish a run in which a file failed to read, whatever its reader made of the failure."""
    if failures := failed_reads():
        raise _InputError(failures[0])


@contextlib.contextmanager
def complete_reads() -> Iterator[None]:
    """Make every failed read of the block an input error, also one that a check handled or reworded."""
    token = _FAILED_READS.set([])
    try:
        try:
            yield
        except GateError as error:
            if failures := failed_reads():
                raise _InputError(failures[0]) from error
            raise
        require_complete_reads()
    finally:
        _FAILED_READS.reset(token)


def _read_regular_at(parent: int, name: str, *, path: Path, nonregular: str) -> bytes:
    handle = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent)
    try:
        with os.fdopen(handle, "rb") as stream:
            if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
                raise GateError(nonregular)
            return stream.read()
    except OSError as error:
        message = f"{path}: input: expected a readable file, got {error}"
        failed_reads().append(message)
        raise _InputError(message) from error


def read_regular(root: Path, relative: str) -> bytes | None:
    """Read bytes from a regular repository entry while rejecting unsafe substitutions.

    A failure after the file opened is an _InputError that the run refuses; see complete_reads.
    """
    parent = -1
    try:
        parent = parent_fd(root, relative)
        name = PurePosixPath(relative).name
        if not stat.S_ISREG(os.stat(name, dir_fd=parent, follow_symlinks=False).st_mode):
            return None
        return _read_regular_at(
            parent, name, path=root / relative, nonregular=f"cannot scan {relative}: expected a regular file",
        )
    except OSError as error:
        raise GateError(f"cannot scan {relative}: {error}") from error
    finally:
        if parent >= 0:
            os.close(parent)


def _input_kind(path: Path) -> str:
    """Describe the entry that stands where a regular input file was expected."""
    try:
        mode = path.lstat().st_mode
    except OSError as error:
        return str(error)
    return "a symlink" if stat.S_ISLNK(mode) else f"a {type_name(mode) or 'directory'}"


def read_input(root: Path, relative: str) -> bytes | None:
    """Read a file that judges the tree through the regular-file guard, or return None when it is absent."""
    expected = f"{root / relative}: input: expected a regular file"
    try:
        content = read_regular(root, relative)
    except _InputError:
        raise
    except GateError as error:
        if isinstance(error.__cause__, FileNotFoundError):
            return None
        raise _InputError(f"{expected}, got {error.__cause__ or error}") from error
    if content is None:
        raise _InputError(f"{expected}, got {_input_kind(root / relative)}")
    return content


_RUFF_EXEMPTION = re.compile(r"(?:^|-)(?:ignores?|exclude|exempt|allow(?:ed)?|suppress)(?:-|$)")


def _ruff_items[Value](value: Value) -> list[str]:
    items = ["true"] if value is True else value
    return [item for item in items if isinstance(item, str)] if isinstance(items, list) else []


def _ruff_entries[Value](value: Value) -> list[str]:
    """Name each entry of an exempting setting: a list item, a nested table's entry or an enabled flag."""
    if isinstance(value, dict):
        return [f"{name}:{entry}" for name, nested in value.items() for entry in _ruff_entries(nested)]
    return _ruff_items(value)


def _ruff_table_exemptions(table: RawTable, prefix: str = "") -> Iterator[tuple[str, str]]:
    for name, value in table.items():
        setting = f"{prefix}{name}"
        if _RUFF_EXEMPTION.search(name):
            yield from ((setting, entry) for entry in _ruff_entries(value))
        elif isinstance(value, dict):
            yield from _ruff_table_exemptions(value, f"{setting}.")


def ruff_exemptions(root: Path, check: CheckDef) -> Iterator[tuple[str, str, str]]:
    """Name the config file, setting and entry of everything a lint check's Ruff config exempts."""
    if not isinstance(check.spec, _RuffSpec):
        return
    name = check.spec.ruff_path
    content = read_input(root, name)
    if content is not None:
        for setting, entry in _ruff_table_exemptions(ruff_settings(content, name)):
            yield name, setting, entry


def _ruff_check_allowances(root: Path, check: CheckDef) -> tuple[Allowance, ...]:
    return tuple(
        Allowance(
            "ruff-exemption", f"checks.{check.id}.ruff_config", f"{name}:{setting}:{entry}",
            check.id, (name,),
        )
        for name, setting, entry in ruff_exemptions(root, check)
    )


def _inventory_allowances(config: Config) -> tuple[Allowance, ...]:
    rows = [
        Allowance(
            CLASSIFICATION_KIND, RULE_FIELD, f"{rule.pattern}:{rule.class_name}", INVENTORY,
        )
        for rule in config.rules
        if (definition := config.classes.get(rule.class_name)) is not None
        and (definition.test or not definition.code)
    ]
    rows.extend(
        Allowance(UNKNOWN_CHECK_KIND, f"checks.{name}.{ADAPTER_FIELD}", f"{name}:{adapter}", INVENTORY)
        for name, adapter in config.unknown_checks
    )
    return tuple(rows)


def _all_allowances(root: Path, config: Config) -> tuple[Allowance, ...]:
    """List every policy and Ruff configuration allowance entry."""
    rows = [*config.owner_allowances(HYGIENE), *_inventory_allowances(config)]
    for check in config.checks.values():
        rows.extend(check_allowances(root, config, check))
    return ordered_allowances(rows)


def check_allowances(root: Path, config: Config, check: CheckDef) -> tuple[Allowance, ...]:
    """List the allowances owned by one configured check or built-in."""
    return ordered_allowances((
        *config.owner_allowances(check.id),
        *_ruff_check_allowances(root, check),
    ))


def input_sha256(content: bytes | None) -> str | None:
    """Digest the bytes read_input returned, or return None for an absent input."""
    if content is None:
        return None
    return hashlib.sha256(content).hexdigest()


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


def _shebang_language(first_line: str, path: PurePath | str) -> str | None:
    """Return the language a shebang launches when its interpreter is a known one."""
    name = _shebang_interpreter(first_line, path) or ""
    return INTERPRETER_LANGUAGE.get(_INTERPRETER_VERSION.sub("", name))


def interpreter_language(command: str) -> str | None:
    """Return the language a bare COMMAND name launches, ignoring any version suffix."""
    return INTERPRETER_LANGUAGE.get(_INTERPRETER_VERSION.sub("", command))


def _path_source(path: PurePosixPath | Path) -> _SourceClassification:
    language = _path_language(path)
    return _SourceClassification(language, code=_is_programming_language(language))


def _regular_source(first_line: str, path: PurePosixPath | Path) -> _SourceClassification:
    language = _shebang_language(first_line, path)
    if language is None:
        return _path_source(path)
    return _SourceClassification(language, code=_is_programming_language(language))


def blob_language(relative: str, content: bytes) -> str | None:
    """Classify a regular Git blob by the decision source_language makes for a regular file."""
    return _regular_source(bounded_shebang(content), PurePosixPath(relative)).language


def source_language(
    path: Path, relative: str, *, selected: bool = False,
) -> _SourceClassification:
    """Classify a file by its interpreter, basename, or suffix.

    A file is code when the detected language is a programming language; a
    symlink without a named language defers until a check selects it.
    """
    fallback = _path_source(path)
    mode = path.lstat().st_mode
    if stat.S_ISREG(mode):
        return _regular_source(_shebang_line(path), path)
    if stat.S_ISLNK(mode) and fallback.language is None:
        if not selected:
            return _SourceClassification(None, code=False, deferred=True)
        return _selected_link_source(path)
    return fallback


def _selected_link_source(path: Path) -> _SourceClassification:
    language = _shebang_language(_shebang_line(path), path) if path.is_file() else None
    return _SourceClassification(language, code=_is_programming_language(language))


@dataclass(frozen=True, order=True)
class DynamicEvaluation:
    """Locate one dynamic evaluation construct that static readers cannot inspect."""

    path: str
    line: int
    construct: str


class InventoryClasses(dict[str, str]):
    """Inventory classes and the source languages decided alongside them."""

    def __init__(
        self, classes: dict[str, str], sources: dict[str, _SourceClassification], tracked: set[str],
        *, gitlinks: set[str], code_classes: frozenset[str] = frozenset(),
    ) -> None:
        super().__init__(classes)
        self.gitlinks = gitlinks
        self.code_paths = frozenset(
            path for path, source in sources.items()
            if source.code or classes.get(path) in code_classes
        )
        self.tracked_code_paths = self.code_paths & tracked
        self.languages: dict[str, str | None] = {}
        self.deferred_links: set[str] = set()
        for path, source in sources.items():
            if source.deferred:
                self.deferred_links.add(path)
            else:
                self.languages[path] = source.language


def _selected_language(root: Path, path: str) -> str | None:
    try:
        return source_language(root / path, path, selected=True).language
    except OSError as error:
        raise GateError(f"cannot read shebang of {path}: {error}") from error


class MeasurementUnavailableError(UnsupportedError):
    """The selected language has no driver for a requested measurement."""


def partition_languages[Language: str | None](sources: Mapping[str, Language]) -> dict[Language, list[str]]:
    """Group source paths by their detected language while retaining unclassified inputs."""
    groups: dict[Language, list[str]] = {}
    for path, language in sources.items():
        groups.setdefault(language, []).append(path)
    return groups


def inventoried_source_languages(
    root: Path, paths: list[str], classes: dict[str, str],
) -> dict[str, str | None]:
    """Return selected languages without reading symlinks deferred by inventory."""
    if isinstance(classes, InventoryClasses):
        return {path: classes.languages.get(path) for path in paths if path not in classes.deferred_links}
    return {path: _selected_language(root, path) for path in paths}


def source_languages(
    root: Path, paths: list[str], classes: dict[str, str],
) -> dict[str, str | None]:
    """Return recorded languages, resolving deferred links among selected paths."""
    if isinstance(classes, InventoryClasses):
        for path in sorted(classes.deferred_links.intersection(paths)):
            classes.languages[path] = _selected_language(root, path)
            classes.deferred_links.remove(path)
    return inventoried_source_languages(root, paths, classes)


def _reject_special_files(
    root: Path, entries: list[_GitFile]
) -> tuple[list[_GitFile], list[Violation]]:
    kept: list[_GitFile] = []
    violations: list[Violation] = []
    for entry in entries:
        if entry.gitlink:
            kept.append(entry)
            continue
        try:
            kind = _entry_type(root / entry.path)
        except OSError as error:
            violations.append(inventory_violation(
                UNREADABLE_FILE, entry.path, f"{entry.path}: cannot inspect: {error}",
            ))
            continue
        if kind is not None:
            violations.append(inventory_violation(
                _UNSUPPORTED_FILE, entry.path,
                f"{entry.path}: unsupported file type {kind} (expected a regular file or symlink)",
            ))
            continue
        kept.append(entry)
    return kept, violations


def _known_names(names: Iterable[str]) -> str:
    return ", ".join(names) or "none"


_FILE_HIT_MESSAGES = {
    0: (_UNCLASSIFIED_FILE, "{relative}: unclassified (no rule matches)"),
    1: None,
    2: (_AMBIGUOUS_FILE, "{relative}: matches {count} rules ({patterns})"),
}

_RULE_CHECKS = (
    (
        _EMPTY_PATTERN,
        lambda rule, config: not rule.pattern,
        "rule[{index}]: empty pattern (expected a non-empty pattern)",
    ),
    (
        _EMPTY_REASON,
        lambda rule, config: not rule.reason.strip(),
        "rule[{index}] (pattern {pattern}): empty reason "
        "(expected a non-empty reason)",
    ),
    (
        _UNKNOWN_CLASS,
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
    violations: list[Violation]
    matched: list[int]
    classes: dict[str, str]
    gitlinks: set[str]
    sources: dict[str, _SourceClassification] = field(default_factory=dict)

    def validate(self) -> tuple[list[str], InventoryClasses, list[Violation]]:
        files = [entry.path for entry in self.entries]
        self._check_rules()
        self._classify_files()
        modules = self.config.module_dirs
        if modules is not None:
            self._check_module_placement(set(files) - self.gitlinks, modules)
            self.violations.extend(_unused_module_violations(self.entries, self.gitlinks, modules))
        self.violations.extend(_unused_rule_violations(self.config.rules, self.matched))
        classes = InventoryClasses(
            self.classes, self.sources, _tracked_paths(self.entries), gitlinks=self.gitlinks,
            code_classes=frozenset(
                name for name, class_def in self.config.classes.items() if class_def.code
            ),
        )
        return files, classes, self.violations

    def _check_rules(self) -> None:
        known = _known_names(sorted(self.config.classes))
        for rule, (kind, invalid, message) in product(
            self.config.rules, _RULE_CHECKS
        ):
            if invalid(rule, self.config):
                self.violations.append(inventory_violation(kind, f"rule[{rule.index}]", message.format(
                    index=rule.index,
                    pattern=repr(rule.pattern),
                    class_name=repr(rule.class_name),
                    known_classes=known,
                )))

    def _classify_files(self) -> None:
        for entry in self.entries:
            indices = [index for index, _ in matching_rules(entry.path, self.config.rules)]
            for index in indices:
                self.matched[index] += 1
            patterns = ", ".join(repr(self.config.rules[index].pattern) for index in indices)
            problem = _FILE_HIT_MESSAGES[min(len(indices), 2)]
            if problem is not None:
                kind, message = problem
                self.violations.append(inventory_violation(kind, entry.path, message.format(
                    relative=entry.path, count=len(indices), patterns=patterns,
                )))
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
            self.violations.append(inventory_violation(
                _MISCLASSIFIED_CODE, relative,
                f"{relative}: code file classified as {rule.class_name!r} (rule {rule.pattern!r})",
            ))

    def _record_source(self, relative: str) -> _SourceClassification | None:
        try:
            source = source_language(self.root / relative, relative)
        except OSError as error:
            self.violations.append(inventory_violation(
                UNREADABLE_FILE, relative, f"{relative}: cannot read shebang: {error}",
            ))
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
                self.violations.append(inventory_violation(
                    _MISPLACED_CODE, relative,
                    f"{relative}: code file outside declared module directories ({declared})",
                ))


def _outside_module_paths(paths: set[str], modules: tuple[str, ...]) -> list[str]:
    prefixes = tuple(f"{module}/" for module in modules)
    return [path for path in sorted(paths) if not path.startswith(prefixes)]


def _tracked_paths(entries: list[_GitFile]) -> set[str]:
    return {entry.path for entry in entries if entry.mode is not None}


def _unused_rule_violations(rules: tuple[Rule, ...], matched: list[int]) -> list[Violation]:
    return [
        inventory_violation(
            _UNUSED_RULE, f"rule[{rule.index}]",
            f"rule[{rule.index}] (pattern {rule.pattern!r}): matches no file",
        )
        for rule, hits in zip(rules, matched, strict=True)
        if hits == 0
    ]


def _unused_module_violations(
    entries: list[_GitFile], gitlinks: set[str], modules: tuple[str, ...]
) -> list[Violation]:
    tracked = _tracked_paths(entries) - gitlinks
    return [
        inventory_violation(
            _UNUSED_DIRECTORY, module,
            f"module_dirs: unused module directory {module!r} (contains no tracked file)",
        )
        for module in modules
        if not any(path.startswith(f"{module}/") for path in tracked)
    ]


def validate_inventory(
    root: Path, config: Config
) -> tuple[list[str], InventoryClasses, list[Violation]]:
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
    *, unknown: bool, violations: Sequence[Violation], listing: bool
) -> str:
    if unknown:
        return "unknown_class"
    if violations:
        return "violations"
    if listing:
        return "listing"
    return "summary"


def _allowance_lines(root: Path, config: Config, list_class: str | None) -> tuple[str, ...]:
    if list_class is not None:
        return ()
    return tuple(
        f"allowance {row.id} {row.kind} {row.key} {row.subject}" for row in _all_allowances(root, config)
    )


def _inventory_outcome(
    files: list[str],
    classes: dict[str, str],
    violations: Sequence[Violation],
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


def _listing_outcome(root: Path, config: Config) -> tuple[int, str, tuple[str, ...]]:
    try:
        return 0, "stdout", _allowance_lines(root, config, None)
    except GateError as error:
        return _inventory_lines("error", {"value": error})


def _inventory_result(
    root: Path, config: Config, list_class: str | None,
) -> tuple[int, str, tuple[str, ...]]:
    if list_class is not None and list_class not in config.classes:
        return _inventory_outcome([], {}, [], config, list_class)
    try:
        files, classes, violations = validate_inventory(root, config)
        allowances = _allowance_lines(root, config, list_class)
    except GateError as error:
        return _inventory_lines("error", {"value": error})
    status, stream, lines = _inventory_outcome(files, classes, violations, config, list_class)
    return status, stream, (*lines, *allowances)


def command_inventory(
    root: Path, config: Config, list_class: str | None = None, *, listing: bool = False
) -> int:
    """Print inventory results or the selected class's paths and return the CLI status."""
    status, stream, lines = (
        _listing_outcome(root, config) if listing else _inventory_result(root, config, list_class)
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


def _size_violation(root: Path, relative: str, max_bytes: int) -> Violation | None:
    try:
        info = (root / relative).lstat()
    except OSError as error:
        return _hygiene_violation(UNREADABLE_FILE, relative, f"{relative}: cannot measure size: {error}")
    kind = type_name(info.st_mode)
    if kind is not None:
        return _hygiene_violation(
            _UNSUPPORTED_FILE, relative,
            f"{relative}: unsupported file type {kind} (expected a regular file or symlink)",
        )
    if info.st_size > max_bytes:
        return _hygiene_violation(
            _OVERSIZED_FILE, relative, f"{relative}: {info.st_size} bytes exceeds max_bytes {max_bytes}",
        )
    return None


def _size_violations(root: Path, entries: list[_GitFile], max_bytes: int) -> list[Violation]:
    violations = []
    for entry in entries:
        if not entry.gitlink:
            problem = _size_violation(root, entry.path, max_bytes)
            if problem is not None:
                violations.append(problem)
    return violations


def _publication_violations(ignored: list[str], config: Config) -> list[Violation]:
    patterns = tuple(tree.pattern for tree in config.publication_trees)
    return [
        _hygiene_violation(_IGNORED_FILE, path, f"tracked file matches ignore rules: {path}")
        for path in ignored if not _matches_patterns(path, patterns)
    ]


def _forbidden_path_violations(entries: list[_GitFile], patterns: tuple[str, ...]) -> list[Violation]:
    return [
        _hygiene_violation(_FORBIDDEN_PATH, entry.path, f"forbidden artifact path: {entry.path}")
        for entry in entries if _matches_patterns(entry.path, patterns)
    ]


def hygiene_result(root: Path, config: Config) -> _HygieneResult:
    """Check path types, publication allowances and file sizes against repository policy."""
    try:
        ignored = _ignored_tracked_files(root)
        entries = enumerate_entries(root)
    except GateError as error:
        return _HygieneResult([], "", error)
    unexpected = _publication_violations(ignored, config)
    if unexpected:
        return _HygieneResult(unexpected, "")
    violations = _size_violations(root, entries, config.max_bytes)
    violations.extend(_forbidden_path_violations(entries, config.forbidden_paths))
    return _HygieneResult(violations, f"hygiene: {len(entries)} files within {config.max_bytes} bytes")


def command_hygiene(root: Path, config: Config) -> int:
    """Print filesystem policy violations and return the built-in check's process status."""
    result = hygiene_result(root, config)
    messages = result.messages
    for message in messages:
        print(message, file=sys.stderr)
    if not messages:
        print(result.summary)
    return int(bool(messages))
