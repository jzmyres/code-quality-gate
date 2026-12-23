"""Repository inspection, source languages, file inventory and hygiene."""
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
from enum import StrEnum
from pathlib import Path, PurePath, PurePosixPath
from typing import ClassVar, Final, NamedTuple, TypedDict

from .policy import (
    Builtin,
    CheckDef,
    Config,
    ConfigError,
    GateError,
    LanguageRegistry,
    UnsupportedError,
    UsageError,
)
from .runner import RunLimits, RunResult, ExecutionOutcome, Scratch
from .runner import run as run

_SHEBANG_LIMIT = 4096
_GIT_INSPECTION_BUDGET_SECONDS = 600

@dataclass(frozen=True)
class _GitLayout:
    """Locate a repository's private and shared Git directories."""
    directory: Path
    common: Path


def _git_subcommand(args: Sequence[str]) -> str | None:
    index = 0
    valued = {
        "-c", "-C", "--git-dir", "--work-tree", "--namespace",
        "--config-env", "--super-prefix", "--attr-source",
    }
    while index < len(args):
        word = args[index]
        if word in valued:
            index += 2
        elif word.startswith("-"):
            index += 1
        else:
            return word
    return None


def _worktree_override(root: Path, args: Sequence[str]) -> list[str]:
    if not os.path.lexists(root / ".git"):
        return []
    if _git_subcommand(args) in {"init", "clone"}:
        return []
    if "--work-tree" in args or any(word.startswith("--work-tree=") for word in args):
        return []
    return ["--work-tree", str(root)]


_DIFF_OPTIONS: Final = (
    "--no-ext-diff",
    "--no-textconv",
    "--ignore-submodules=none",
    "--no-relative",
    "--no-color",
    "--inter-hunk-context=0",
)
_EMPTY_TREES: dict[Path, str] = {}

_UNSUPPORTED_FILE: Final = "unsupported-file"
_UNREADABLE_FILE: Final = "unreadable-file"
_UNCLASSIFIED_FILE: Final = "unclassified-file"
_MISPLACED_CODE: Final = "misplaced-code"
_UNUSED_DIRECTORY: Final = "unused-module-directory"
_IGNORED_FILE: Final = "ignored-file"
_OVERSIZED_FILE: Final = "oversized-file"
_FORBIDDEN_PATH: Final = "forbidden-path"


class Violation(NamedTuple):
    """Report one broken inventory or hygiene rule under its catalog id."""
    rule: str
    subject: str
    message: str

    def __str__(self) -> str:
        return f"{self.rule}: {self.message}"

    @classmethod
    def unreadable(cls, path: str, message: str) -> Violation:
        """Report a file of the inventory that the gate could not read."""
        return _inventory_violation(_UNREADABLE_FILE, path, message)


def _inventory_violation(rule: str, subject: str, message: str) -> Violation:
    return Violation(f"{Builtin.INVENTORY}/{rule}", subject, message)


def _hygiene_violation(rule: str, path: str, message: str) -> Violation:
    return Violation(f"{Builtin.HYGIENE}/{rule}", path, message)


_INTERPRETER_VERSION = re.compile(r"[0-9]+(?:\.[0-9]+)*$")


class SourceLanguage(StrEnum):
    """Name a source language, the suffixes that select it and the namespaces its names bind in.

    The first suffix is the language's usual one. A namespace is empty where no reader resolves names.
    """
    suffixes: tuple[str, ...]
    call_namespace: str
    value_namespace: str

    def __new__(
        cls, name: str, suffixes: tuple[str, ...] = (), call_namespace: str = "", value_namespace: str = "",
    ) -> SourceLanguage:
        """Attach the suffixes and namespaces to the member that equals NAME."""
        member = str.__new__(cls, name)
        member._value_ = name
        member.suffixes = suffixes
        member.call_namespace = call_namespace
        member.value_namespace = value_namespace
        return member

    __repr__ = str.__repr__

    PYTHON = "python", (".py", ".pyi", ".pyw"), "module", "module"
    BASH = "bash", (".sh", ".bash"), "function", "variable"
    LISP = "lisp", (".el", ".lisp"), "function", "value"
    LISP_DATA = "lisp-data", (".eld",)
    PLAIN_DATA = "plain-data", (".txt", ".patch", ".diff", ".env", ".conf")
    JAVASCRIPT = "javascript", (".js", ".mjs", ".cjs")
    JSX = "jsx", (".jsx",)
    TYPESCRIPT = "typescript", (".ts",)
    TSX = "tsx", (".tsx",)
    JAVA = "java", (".java",)
    KOTLIN = "kotlin", (".kt", ".kts")
    SCALA = "scala", (".scala",)
    CSHARP = "csharp", (".cs",)
    GO = "go", (".go",)
    RUST = "rust", (".rs",)
    C_SOURCE = "c", (".c",)
    C_HEADER = "c-header", (".h",)
    CPP = "cpp", (".cc", ".cpp", ".cxx", ".hpp")
    RUBY = "ruby", (".rb",)
    PHP = "php", (".php",)
    SWIFT = "swift", (".swift",)
    CLOJURE = "clojure", (".clj",)
    ELIXIR = "elixir", (".ex", ".exs")
    ERLANG = "erlang", (".erl",)
    HASKELL = "haskell", (".hs",)
    OCAML = "ocaml", (".ml",)
    LUA = "lua", (".lua",)
    PERL = "perl", (".pl",)
    R_SCRIPT = "r", (".r",)
    SQL = "sql", (".sql",)
    MARKDOWN = "markdown", (".md",)
    JSON = "json", (".json",)
    MAKE = "make", (".mk",)
    TOML = "toml", (".toml",)
    YAML = "yaml", (".yaml", ".yml")

    @property
    def suffix(self) -> str:
        """Give the suffix that files of the language usually carry."""
        return self.suffixes[0]

    @classmethod
    def of_suffix(cls, suffix: str) -> str | None:
        """Name the language a file suffix selects."""
        return _LANGUAGE_BY_SUFFIX.get(suffix)

    @classmethod
    def of_interpreter(cls, command: str) -> str | None:
        """Name the language a bare COMMAND launches, ignoring any version suffix."""
        return _INTERPRETER_LANGUAGE.get(_INTERPRETER_VERSION.sub("", command))


_LANGUAGE_BY_SUFFIX = {suffix: language.value for language in SourceLanguage for suffix in language.suffixes}
_LANGUAGE_BY_NAME = dict.fromkeys(("makefile", "gnumakefile"), SourceLanguage.MAKE.value)
_INTERPRETER_LANGUAGE = dict.fromkeys(
    ("sh", "bash", "rbash", "dash", "ksh", "mksh", "posh"), SourceLanguage.BASH.value,
) | {"python": SourceLanguage.PYTHON.value, "emacs": SourceLanguage.LISP.value}
_DATA_LANGUAGES = frozenset({
    SourceLanguage.MARKDOWN, SourceLanguage.JSON, SourceLanguage.TOML, SourceLanguage.YAML,
    SourceLanguage.MAKE, SourceLanguage.LISP_DATA, SourceLanguage.PLAIN_DATA,
})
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
        return [f"{Builtin.HYGIENE}: {line}" for line in lines]

    def show(self) -> bool:
        """Print the problems on the error stream or the summary, and tell whether the check passed."""
        messages = self.messages
        for message in messages:
            print(message, file=sys.stderr)
        if not messages:
            print(self.summary)
        return not messages


class GitInspectionError(GateError):
    """Preserve the failed Git command and any subprocess result for higher-level diagnostics."""
    def __init__(self, message: str, argv: list[str], *, result: RunResult | None = None) -> None:
        super().__init__(message)
        self.argv = argv
        self.result = result


@dataclass(frozen=True)
class Repository:
    """Read the files under a root and inspect them with Git under one invocation policy.

    The Git inspections need the root to be the top of a work tree; reading a file does not.
    """
    root: Path
    env: dict[str, str] | None = field(default=None, kw_only=True)
    limits: RunLimits = field(
        default=RunLimits(budget_seconds=_GIT_INSPECTION_BUDGET_SECONDS, capture_limit=None), kw_only=True,
    )
    execute: Callable[..., RunResult] | None = field(default=None, kw_only=True)

    @staticmethod
    def diff_options(*, renames: bool = False) -> tuple[str, ...]:
        """State the options of every gate diff and the rename policy it requests."""
        return ("--find-renames" if renames else "--no-renames", *_DIFF_OPTIONS)

    @classmethod
    def resolve(cls, value: str | None) -> Repository:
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
        repository = cls(root)
        top = Path(repository._toplevel())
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
        return repository

    def _toplevel(self) -> str:
        try:
            return self.run(["rev-parse", "--show-toplevel"], "git rev-parse").stdout_text.strip()
        except GitInspectionError as error:
            result = error.result
            assert result is not None
            outcome = ExecutionOutcome.from_execution(result.execution)
            if not outcome.completed:
                detail = _git_failure_detail(result, (0,))
                if outcome.error:
                    raise UsageError(f"{self.root}: cannot run git: {detail}") from error
            else:
                detail = result.stderr_text.strip() or "git rev-parse failed"
            raise UsageError(
                f"{self.root}: expected the top level of a git work tree, got {detail}"
            ) from error

    def run(self, args: list[str], what: str, *, expected: tuple[int, ...] = (0,)) -> RunResult:
        """Run one Git inspection of the repository and reject unexpected exit statuses."""
        command = _git_subcommand(args)
        if command == "diff" or (command == "log" and any(
            option in args
            for option in ("--patch", "--numstat", "--raw", "--name-only", "--name-status", "--follow")
        )):
            return self._run_diff(args, what, expected=expected)
        return self._run_git(args, what, expected=expected)

    def _git_layout(self) -> _GitLayout:
        marker = self.root / ".git"
        if marker.is_dir():
            git_dir = marker
        else:
            target = marker.read_text(encoding="utf-8").strip().removeprefix("gitdir:").strip()
            git_dir = (self.root / Path(target)).resolve()
        commondir = git_dir / "commondir"
        if commondir.is_file():
            common = (git_dir / commondir.read_text(encoding="utf-8").strip()).resolve()
        else:
            common = git_dir
        return _GitLayout(git_dir, common)

    def _link_directory(self, target: Path, name: str, sources: tuple[Path, Path]) -> None:
        target.mkdir()
        for source in sources:
            entries = source / name
            if not entries.is_dir():
                continue
            for entry in entries.iterdir():
                destination = target / entry.name
                if not os.path.lexists(destination):
                    os.symlink(entry, destination)

    def _populate_git_view(self, view: Path, layout: _GitLayout) -> None:
        objects = view / "objects"
        (objects / "info").mkdir(parents=True)
        (objects / "info" / "alternates").write_text(
            f"{layout.common / 'objects'}\n", encoding="utf-8",
        )
        for name in ("refs", "logs"):
            self._link_directory(view / name, name, (layout.common, layout.directory))
        (view / "HEAD").write_bytes((layout.directory / "HEAD").read_bytes())
        seen = {"objects", "info", "refs", "logs", "commondir", "gitdir", "HEAD"}
        for source in (layout.directory, layout.common):
            for entry in sorted(source.iterdir(), key=lambda item: item.name):
                if entry.name in seen:
                    continue
                seen.add(entry.name)
                os.symlink(entry, view / entry.name)

    def _run_diff(
        self, args: list[str], what: str, *, expected: tuple[int, ...] = (0,),
    ) -> RunResult:
        layout = self._git_layout()
        with Scratch.directory(prefix="qg-git-view-") as directory:
            view = Path(directory)
            self._populate_git_view(view, layout)
            empty_tree = _EMPTY_TREES.get(self.root)
            if empty_tree is None:
                result = Repository(self.root).run(
                    ["hash-object", "-t", "tree", os.devnull], "attribute source tree",
                )
                empty_tree = result.stdout_text.strip()
                _EMPTY_TREES[self.root] = empty_tree
            prefix = [
                "--git-dir", str(view),
                "--work-tree", str(self.root),
                "--attr-source", empty_tree,
            ]
            return self._run_git([*prefix, *args], what, expected=expected)

    def _run_git(
        self, args: list[str], what: str, *, expected: tuple[int, ...] = (0,),
    ) -> RunResult:
        argv = [
            "git",
            "--no-optional-locks",
            "--no-replace-objects",
            "-c",
            f"safe.directory={self.root}",
            "-c",
            "core.fsmonitor=false",
            "-c",
            "diff.autoRefreshIndex=false",
            "-c",
            "core.excludesFile=/dev/null",
            "-c",
            "core.attributesFile=/dev/null",
            "-c",
            "core.quotePath=false",
            "-C",
            str(self.root),
            *_worktree_override(self.root, args),
            *args,
        ]
        launch = run if self.execute is None else self.execute
        result = launch(argv, env=self.env, limits=self.limits)
        outcome = ExecutionOutcome.from_execution(result.execution)
        if outcome.completed and result.returncode in expected:
            return result
        detail = _git_failure_detail(result, expected)
        raise GitInspectionError(f"{what} failed: {detail}", argv, result=result)

    def records(self, args: list[str], what: str) -> list[str]:
        """List the NUL-delimited records Git prints, with surrogate escapes for non-UTF-8 names."""
        raw = self.run(args, what).stdout
        return [record for record in raw.decode("utf-8", "surrogateescape").split("\0") if record]

    def commit(self, value: str) -> tuple[str | None, str]:
        """Give the commit VALUE names, and why it does not when it names none."""
        checked = self.run(
            ["rev-parse", "--verify", "--quiet", "--end-of-options", f"{value}^{{commit}}"],
            f"git rev-parse for {value!r}", expected=(0, 1),
        )
        if checked.returncode == 1:
            return None, "got no such revision"
        return checked.stdout_text.strip(), ""

    def entries(self) -> list[_GitFile]:
        """Enumerate repository entries, including gitlinks with no worktree entry.

        A gitlink names a commit rather than a file.
        """
        deleted = set(self.records(["ls-files", "--deleted", "-z"], "deleted-file enumeration"))
        entries = [entry for entry in self._staged() if entry.gitlink or entry.path not in deleted]
        entries.extend(_GitFile(name, None) for name in self.untracked_files("file enumeration"))
        return sorted(entries, key=lambda entry: entry.path)

    def _staged(self) -> Iterator[_GitFile]:
        for record in self.records(["ls-files", "-s", "-z"], "file enumeration"):
            metadata, _separator, name = record.partition("\t")
            fields = metadata.split()
            yield _GitFile(name, fields[0] if fields else None)

    def untracked_files(self, what: str = "untracked-file selection") -> list[str]:
        """List repository paths outside the index while honoring tracked ignore files."""
        return self.records(["ls-files", "--others", "--exclude-per-directory=.gitignore", "-z"], what)

    def worktree_clean(self, commit: str, operation: str) -> bool:
        """Report whether tracked changes, untracked paths and hidden index edits are all absent."""
        status = self.run(
            ["status", "--porcelain", "--untracked-files=all", "--ignore-submodules=none"], operation,
        )
        if status.stdout:
            return False
        return not self.untracked_files(operation) and not any(
            live.changed for live in self.compare_hidden_paths(commit, operation).values()
        )

    def changed_paths(self, commit: str, operation: str) -> set[str]:
        """Combine committed, staged and working-tree changes while honoring hidden index flags."""
        names = set()
        for comparison in ([commit, "HEAD"], ["--cached"], []):
            names.update(self._diff_names(comparison, operation))
        hidden = self.compare_hidden_paths(commit, operation)
        names.update(path for path, live in hidden.items() if live.changed)
        return names

    def live_diff_paths(self, commit: str, operation: str, *, include_deleted: bool) -> list[str]:
        """Return the live changes against the judged commit, optionally retaining deletions."""
        present = [] if include_deleted else ["--diff-filter=ACMRTUXB"]
        names = dict.fromkeys(self._diff_names([*present, commit], operation))
        for path, live in self.compare_hidden_paths(commit, operation).items():
            if live.changed and (include_deleted or live.live_mode is not None):
                names[path] = None
            else:
                names.pop(path, None)
        return list(names)

    def _diff_names(self, comparison: list[str], operation: str) -> list[str]:
        options = ["--name-only", *self.diff_options(), "-z"]
        return self.records(["diff", *options, *comparison, "--"], operation)

    def compare_hidden_paths(self, commit: str, operation: str) -> dict[str, _LiveComparison]:
        """Read paths masked by Git index flags and compare their live blobs with the specified commit."""
        hidden = self._hidden_paths(operation)
        if not hidden:
            return {}
        base = {}
        for row in self.records(["ls-tree", "-rz", commit], operation):
            metadata, path = row.split("\t", 1)
            if path in hidden:
                mode, _, digest = metadata.split()
                base[path] = mode, digest
        return {path: self._live_comparison(path, base.get(path), operation) for path in sorted(hidden)}

    def _hidden_paths(self, operation: str) -> set[str]:
        rows = self.records(["ls-files", "-v", "-z"], operation)
        return {row[2:] for row in rows if row[0].islower() or row[0] == "S"}

    def _live_comparison(self, path: str, base: tuple[str, str] | None, operation: str) -> _LiveComparison:
        mode, digest = base or (None, None)
        try:
            stamp = self.stamp(path)
            if stamp is None:
                return _LiveComparison(mode, None, None, mode is not None)
            live_mode, content = self.blob(path, stamp[2])
            final = self.stamp(path)
        except (OSError, GateError) as error:
            raise GateError(f"{operation}: cannot verify live input {path!r}: {error}") from error
        if final != stamp:
            raise GateError(f"{operation}: live input {path!r} changed during inspection")
        live_digest = _worktree_digest(content, digest)
        return _LiveComparison(mode, live_mode, content, base != (live_mode, live_digest))

    def open_parent(self, relative: str) -> int:
        """Open a path's parent relative to the root without following directory symlinks."""
        descriptor = os.open(self.root, os.O_RDONLY | os.O_DIRECTORY)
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

    def stamp(self, relative: str) -> tuple[int, ...] | None:
        """Capture file identity and stat metadata for later evidence freshness comparisons."""
        try:
            parent = self.open_parent(relative)
            try:
                info = os.stat(PurePosixPath(relative).name, dir_fd=parent, follow_symlinks=False)
            finally:
                os.close(parent)
        except (FileNotFoundError, NotADirectoryError):
            return None
        return (info.st_dev, info.st_ino, info.st_mode, info.st_size, info.st_mtime_ns, info.st_ctime_ns)

    def blob(self, relative: str, mode: int) -> tuple[str | None, bytes | None]:
        """Compute the Git blob identity of a live regular file or link using its index mode."""
        if stat.S_ISLNK(mode):
            return "120000", self._link(relative)
        if not stat.S_ISREG(mode):
            return None, None
        return "100755" if mode & stat.S_IXUSR else "100644", self.read(relative)

    def _link(self, relative: str) -> bytes:
        parent = self.open_parent(relative)
        try:
            return os.readlink(os.fsencode(PurePosixPath(relative).name), dir_fd=parent)
        finally:
            os.close(parent)

    def read(self, relative: str) -> bytes | None:
        """Read bytes from a regular repository entry while rejecting unsafe substitutions.

        A failure after the file opened is an _InputError that the run refuses; see ReadRecord.
        """
        parent = -1
        try:
            parent = self.open_parent(relative)
            name = PurePosixPath(relative).name
            if not stat.S_ISREG(os.stat(name, dir_fd=parent, follow_symlinks=False).st_mode):
                return None
            return _read_regular_at(
                parent, name, path=self.root / relative,
                nonregular=f"cannot scan {relative}: expected a regular file",
            )
        except OSError as error:
            raise GateError(f"cannot scan {relative}: {error}") from error
        finally:
            if parent >= 0:
                os.close(parent)

    def read_input(self, relative: str) -> bytes | None:
        """Read a file that judges the tree through the regular-file guard, or None when it is absent."""
        path = self.root / relative
        expected = f"{path}: input: expected a regular file"
        try:
            content = self.read(relative)
        except _InputError:
            raise
        except GateError as error:
            if isinstance(error.__cause__, FileNotFoundError):
                return None
            raise _InputError(f"{expected}, got {error.__cause__ or error}") from error
        if content is None:
            raise _InputError(f"{expected}, got {_input_kind(path)}")
        return content

    def read_text(self, relative: str) -> str:
        """Decode a source file as UTF-8 and name it in any read failure."""
        try:
            return (self.root / relative).read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError) as error:
            raise GateError(f"cannot read {relative}: {error}") from error


def _git_failure_detail(result: RunResult, expected: tuple[int, ...]) -> str:
    outcome = ExecutionOutcome.from_execution(result.execution)
    diagnostic = result.stderr_text.strip()
    if not outcome.completed:
        detail = result.error or f"git {result.execution}"
        return f"{detail}: {diagnostic}" if diagnostic else detail
    if diagnostic:
        statuses = " or ".join(map(str, expected))
        return f"expected exit status {statuses}, got {result.returncode}: {diagnostic}"
    return f"git exited {result.returncode}"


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
        repository = Repository(root)
        if self.source != "base" or self.commit != repository.commit("HEAD")[0]:
            return False
        return repository.worktree_clean(self.commit, "judged-diff clean-tree detection")


@dataclass(frozen=True)
class DiffBaseOverride:
    """The commit the diff checks of one run judge from, resolved once.

    --diff-base names the change the caller judges: a runner's item base, a
    landing check's main commit, or CI's pushed base.  It replaces the policy
    base and never falls back to it, so an unusable value is an error.  A check
    whose scope judges the whole tree keeps its policy base.  A run passes its
    one resolved value to every check, so a moving branch cannot change it.
    """

    base: DiffBase | None = None
    error: ConfigError | None = None
    policy_bases: dict[str, tuple[str | None, str]] = field(default_factory=dict)

    @classmethod
    def requested(cls, root: Path, value: str | None) -> DiffBaseOverride:
        """Resolve --diff-base once, keeping a failure for each diff check."""
        if value is None:
            return cls()
        if not value.strip():
            return cls(
                error=ConfigError(
                    f"--diff-base {value!r}: expected a commit id, "
                    "got an empty value"
                )
            )
        commit, problem = Repository(root).commit(value)
        if commit is None:
            return cls(
                error=ConfigError(
                    f"--diff-base {value!r}: expected an existing commit, "
                    f"{problem}"
                )
            )
        return cls(base=DiffBase(commit, "--diff-base"))

    def pin(self, root: Path, references: Iterable[str]) -> None:
        """Resolve requested comparison references before a check can move them."""
        if self.base is None and self.error is None:
            for ref in references:
                self.policy_revision(root, ref)

    def policy_revision(self, root: Path, reference: str) -> tuple[str | None, str]:
        """Resolve a policy reference once before using it to judge changes."""
        if reference not in self.policy_bases:
            self.policy_bases[reference] = Repository(root).commit(reference)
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


@dataclass(frozen=True)
class _LiveComparison:
    base_mode: str | None
    live_mode: str | None
    content: bytes | None
    changed: bool


def _worktree_digest(content: bytes | None, expected: str | None) -> str | None:
    if content is None or expected is None:
        return None
    algorithm = "sha1" if len(expected) == 40 else "sha256"
    return hashlib.new(algorithm, f"blob {len(content)}\0".encode() + content).hexdigest()


@dataclass
class CheckScope:
    """Track the requested check scope and any evidence that causes it to widen.

    MAP_NAMES lists every scope with the name the repository map shows for it.
    """
    FULL: ClassVar[str] = "full"
    PARTIAL: ClassVar[str] = "partial"
    TARGETED: ClassVar[str] = "targeted"
    PREFLIGHT: ClassVar[str] = "preflight"
    MAP_NAMES: ClassVar[Mapping[str, str]] = {
        FULL: FULL, PARTIAL: TARGETED, TARGETED: TARGETED, PREFLIGHT: TARGETED,
    }

    Report = TypedDict("Report", {
        "scope": str,
        "base": str | None,
        "resolved_base": str | None,
        "diff_base": dict[str, str] | None,
        "policy_diff_bases": dict[str, str],
        "changed_paths": list[str] | None,
        "widening_reasons": list[str],
    }, total=False)

    name: str
    reference: str | None = None
    commit: str | None = None
    changed: frozenset[str] | None = None
    reason: str | None = None
    reasons: list[str] = field(default_factory=list)
    judged: DiffBaseOverride = field(default_factory=DiffBaseOverride)

    @classmethod
    def requested(
        cls, *, full: bool = False, only: list[str] | None = None, base: str | None = None,
        preflight: bool = False,
    ) -> CheckScope:
        """Derive the initial evaluation scope from CLI selectors."""
        if preflight:
            return cls(cls.PREFLIGHT)
        if full:
            return cls(cls.FULL)
        if only is not None:
            return cls(cls.PARTIAL, base)
        return cls(cls.TARGETED, base if base is not None else "main")

    def resolve(self, root: Path, explicit_base: str | None, judged: str | None) -> None:
        """Resolve the judged commit and changed files, widening when Git evidence is incomplete."""
        self.judged = DiffBaseOverride.requested(root, judged)
        repository = Repository(root)
        if self.name == self.PREFLIGHT:
            self._resolve_preflight(repository, judged)
            return
        if self.reference is None:
            return
        commit, problem = repository.commit(self.reference)
        if commit is None:
            self._unresolved(explicit_base, problem)
            return
        operation = f"check: --base {self.reference!r}: changed-file selection"
        self.commit = _merge_base(repository, commit, operation)
        if self.commit is None:
            self.reason = f"scope merge base unavailable for {self.reference!r}"
            return
        self.changed = _scope_paths(repository, self.commit, operation)

    def _resolve_preflight(self, repository: Repository, judged: str | None) -> None:
        base = self.judged.base
        if base is None:
            raise UsageError(str(self.judged.error))
        self.commit = base.commit
        operation = f"check: --preflight --diff-base {judged!r}: changed-file selection"
        self.changed = _scope_paths(repository, base.commit, operation)

    def _unresolved(self, explicit_base: str | None, problem: str) -> None:
        if explicit_base is not None:
            raise UsageError(f"check: --base {explicit_base!r}: expected an existing commit, {problem}")
        self.reason = f"scope base unavailable: {self.reference!r} {problem}"

    def report(self) -> Report:
        """Emit the requested base and effective changed-file scope for the run document."""
        judged = self.judged
        return {
            "scope": self.name,
            "base": self.reference,
            "resolved_base": self.commit,
            "diff_base": judged.base.measurement() if judged.base else None,
            "policy_diff_bases": {
                ref: commit for ref, (commit, _) in judged.policy_bases.items() if commit is not None
            },
            "changed_paths": sorted(self.changed) if self.changed is not None else None,
            "widening_reasons": ([self.reason] if self.reason else []) + self.reasons,
        }


def _merge_base(repository: Repository, commit: str, operation: str) -> str | None:
    result = repository.run(["merge-base", commit, "HEAD"], f"{operation}: merge-base", expected=(0, 1))
    if result.returncode == 1:
        return None
    if base := result.stdout_text.strip():
        return base
    raise GitInspectionError(f"{operation}: merge-base returned no revision", list(result.argv))


def _scope_paths(repository: Repository, commit: str, operation: str) -> frozenset[str]:
    try:
        names = repository.changed_paths(commit, operation)
        return frozenset(names).union(repository.untracked_files(operation))
    except GateError as error:
        raise UsageError(str(error)) from error


def _selects_class(check: CheckDef, name: str) -> bool:
    """Tell whether a check's adapter judges the files of a class and its classes key keeps them."""
    item = InventoryClasses.TABLE.get(name)
    return (
        item is not None and (check.classes is None or name in check.classes)
        and check.judges(test=item.test, code=item.code)
    )


def selection_classes(check: CheckDef, classes: Mapping[str, str]) -> list[str]:
    """Return the classes a check selects, of those its classes key names, else of those the files hold."""
    names = classes.values() if check.classes is None else check.classes
    return sorted(name for name in set(names) if _selects_class(check, name))


def _driver_supported(check: CheckDef, language: str | None, drivers: LanguageRegistry | None) -> bool:
    """Report whether a known language provides the driver a check's profile rule requires."""
    descriptor = check.descriptor
    if drivers is None or descriptor is None:
        return True
    rule = descriptor.profile_rule
    if rule.repository_wide or rule.driver is None:
        return True
    return language is not None and rule.supports(language, drivers)


def _language_selected(
    config: Config, check: CheckDef, path: str, classes: dict[str, str], drivers: LanguageRegistry | None,
) -> bool:
    """Report whether a file's recorded language satisfies the check's binding and driver rule."""
    if not isinstance(classes, InventoryClasses) or path not in classes.languages:
        return True
    language = classes.languages[path]
    bound = config.evidence_languages(check)
    return (not bound or language in bound) and _driver_supported(check, language, drivers)


def _file_selected(
    config: Config, check: CheckDef, path: str, classes: dict[str, str],
    drivers: LanguageRegistry | None,
) -> bool:
    """Report whether one file passes a check's narrowing, kind, language binding and driver rule."""
    return (
        _selects_class(check, classes.get(path, ""))
        and _language_selected(config, check, path, classes, drivers)
    )


def select_files(
    config: Config,
    check: CheckDef,
    files: list[str],
    classes: dict[str, str],
    drivers: LanguageRegistry | None = None,
) -> tuple[list[str], list[str]]:
    """Return the inventoried paths and selected class names for a check definition."""
    descriptor = check.descriptor
    if descriptor is not None and descriptor.selects_inventory_code:
        assert isinstance(classes, InventoryClasses)
        selected = sorted(classes.code_paths.intersection(files))
        return selected, sorted({classes[path] for path in selected})
    names = selection_classes(check, classes)
    selected = sorted(
        path for path in files if _file_selected(config, check, path, classes, drivers)
    )
    return selected, names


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


class _InputError(UsageError):
    """A file the gate reads cannot be read safely or completely."""


class ReadRecord:
    """Record the files that opened and then failed to read, whatever their reader made of the failure."""

    def __init__(self) -> None:
        self.failures: list[str] = []

    @classmethod
    def current(cls) -> ReadRecord:
        """Give the record of the enclosing complete block, or an unkept one outside of it."""
        return _CURRENT_READS.get() or cls()

    def require_complete(self) -> None:
        """Refuse to publish a run in which a file failed to read."""
        if self.failures:
            raise _InputError(self.failures[0])

    @contextlib.contextmanager
    def complete(self) -> Iterator[None]:
        """Make every failed read of the block an input error, also one that a check handled or reworded."""
        token = _CURRENT_READS.set(self)
        try:
            try:
                yield
            except GateError as error:
                if self.failures:
                    raise _InputError(self.failures[0]) from error
                raise
            self.require_complete()
        finally:
            _CURRENT_READS.reset(token)


_CURRENT_READS: ContextVar[ReadRecord | None] = ContextVar("current_reads", default=None)


def _read_regular_at(parent: int, name: str, *, path: Path, nonregular: str) -> bytes:
    handle = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent)
    try:
        with os.fdopen(handle, "rb") as stream:
            if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
                raise GateError(nonregular)
            return stream.read()
    except OSError as error:
        message = f"{path}: input: expected a readable file, got {error}"
        ReadRecord.current().failures.append(message)
        raise _InputError(message) from error


def _input_kind(path: Path) -> str:
    """Describe the entry that stands where a regular input file was expected."""
    try:
        mode = path.lstat().st_mode
    except OSError as error:
        return str(error)
    return "a symlink" if stat.S_ISLNK(mode) else f"a {type_name(mode) or 'directory'}"


def _matches_patterns(value: str, patterns: tuple[str, ...]) -> bool:
    return any(fnmatch.fnmatchcase(value, pattern) for pattern in patterns)


@dataclass(frozen=True)
class Source:
    """Hold a file's detected language, and whether its shebang names an interpreter of no known one."""
    language: str | None
    foreign: bool = field(default=False, kw_only=True)

    @property
    def code(self) -> bool:
        """Report whether the detected language is a programming language rather than data."""
        return self.language is not None and self.language not in _DATA_LANGUAGES

    @staticmethod
    def first_line(content: bytes) -> str:
        """Extract a complete interpreter line within the byte limit used by inventory."""
        return content[:_SHEBANG_LIMIT].decode("utf-8", "replace").split("\n", 1)[0]

    @classmethod
    def of_blob(cls, relative: str, content: bytes) -> Source:
        """Classify a regular Git blob by the decision of_file makes for a regular file."""
        return cls._of_regular(cls.first_line(content), PurePosixPath(relative))

    @classmethod
    def of_file(cls, path: Path) -> Source:
        """Classify a file by its interpreter, basename, or suffix, reading regular link targets too."""
        fallback = cls._of_path(path)
        mode = path.lstat().st_mode
        linked_file = stat.S_ISLNK(mode) and path.is_file()
        if stat.S_ISREG(mode) or linked_file:
            return cls._of_regular(_shebang_line(path), path)
        return fallback

    @classmethod
    def for_file(cls, root: Path, path: str) -> Source:
        """Detect the language of one file of the tree, naming it when it cannot be read."""
        try:
            return cls.of_file(root / path)
        except OSError as error:
            raise GateError(f"cannot read shebang of {path}: {error}") from error

    def file_class(
        self, path: str, *, discovery: tuple[tuple[str, str], ...], gitlink: bool = False,
    ) -> str | None:
        """Name the class the convention places PATH in, or None when it places it in none.

        A file whose content is code is placed in a code class and nowhere else.
        """
        if gitlink:
            return _SUBMODULE_CLASS
        name = PurePosixPath(path)
        if self.code:
            suffix = _TEST_SUFFIX if _is_test_name(name, discovery) else ""
            return f"{self.language}{suffix}"
        if self.foreign:
            return None
        return _non_code_class(name, self.language)

    @classmethod
    def _of_path(cls, path: PurePosixPath | Path) -> Source:
        return cls(_LANGUAGE_BY_NAME.get(path.name.lower(), SourceLanguage.of_suffix(path.suffix.lower())))

    @classmethod
    def _of_regular(cls, first_line: str, path: PurePosixPath | Path) -> Source:
        interpreter = _shebang_interpreter(first_line, path)
        if interpreter is None:
            return cls._of_path(path)
        language = SourceLanguage.of_interpreter(interpreter)
        return cls(cls._of_path(path).language, foreign=True) if language is None else cls(language)


def _shebang_line(path: Path) -> str:
    with path.open("rb") as stream:
        return Source.first_line(stream.read(_SHEBANG_LIMIT))


_TEST_SUFFIX: Final = "-test"
_TEST_DIRECTORY = re.compile(r"^(?:test|tests)$")
_TEST_NAMES: Final = ("test*.py", "*_test.py", "conftest.py", "*-test.el", "*-tests.el")
_DOCUMENT_CLASS: Final = "doc"
_CONFIG_CLASS: Final = "config"
_CI_CLASS: Final = "ci"
_FIXTURE_CLASS: Final = "fixture"
_SUBMODULE_CLASS: Final = "submodule"


@dataclass(frozen=True)
class _FileClass:
    """Say what the files of one class of the convention table are; a code class holds one language."""
    description: str
    language: str | None = None
    test: bool = field(default=False, kw_only=True)

    @property
    def code(self) -> bool:
        """Report whether the class holds source code."""
        return self.language is not None


_DOCUMENT_SUFFIXES: Final = frozenset({".md", ".rst", ".org", ".adoc"})
_DOCUMENT_NAMES: Final = frozenset({"README", "LICENSE", "LICENCE", "COPYING", "NOTICE"})
_CI_DIRECTORY: Final = (".github", "workflows")


def _is_document(path: PurePosixPath) -> bool:
    if path.suffix.lower() in _DOCUMENT_SUFFIXES:
        return True
    return path.name.upper().removesuffix(".TXT") in _DOCUMENT_NAMES


def _in_test_directory(path: PurePosixPath) -> bool:
    return any(_TEST_DIRECTORY.fullmatch(part) for part in path.parts[:-1])


def _non_code_class(path: PurePosixPath, language: str | None) -> str | None:
    if _in_test_directory(path):
        return _FIXTURE_CLASS
    if path.parts[:len(_CI_DIRECTORY)] == _CI_DIRECTORY:
        return _CI_CLASS
    if _is_document(path):
        return _DOCUMENT_CLASS
    if language in _DATA_LANGUAGES or path.name.startswith("."):
        return _CONFIG_CLASS
    return None


def _is_test_name(path: PurePosixPath, discovery: tuple[tuple[str, str], ...]) -> bool:
    if _in_test_directory(path):
        return True
    if path.suffix == ".py" and discovery:
        return any(
            path.is_relative_to(root) and fnmatch.fnmatchcase(path.name, pattern)
            for root, pattern in discovery
        )
    return _matches_patterns(path.name, _TEST_NAMES)


@dataclass(frozen=True, order=True)
class DynamicEvaluation:
    """Locate one dynamic evaluation construct that static readers cannot inspect."""

    path: str
    line: int
    construct: str


class InventoryClasses(dict[str, str]):
    """Inventory classes and the source languages decided alongside them."""

    TABLE: ClassVar[Mapping[str, _FileClass]] = {
        **{
            f"{language}{suffix}": _FileClass(f"{language} {noun}", language, test=bool(suffix))
            for language in SourceLanguage if language not in _DATA_LANGUAGES
            for suffix, noun in (("", "code"), (_TEST_SUFFIX, "tests"))
        },
        _DOCUMENT_CLASS: _FileClass("Documentation and licences"),
        _CONFIG_CLASS: _FileClass("Configuration, lock files and ignore rules"),
        _CI_CLASS: _FileClass("CI workflows"),
        _FIXTURE_CLASS: _FileClass("Data in a test directory", test=True),
        _SUBMODULE_CLASS: _FileClass("Submodules"),
    }

    @classmethod
    def is_test(cls, name: str | None) -> bool:
        """Return whether the class belongs to the suite, including its non-code fixtures."""
        return name is not None and cls.TABLE[name].test

    def __init__(
        self, classes: dict[str, str], sources: dict[str, Source], tracked: set[str],
        *, gitlinks: set[str],
    ) -> None:
        super().__init__(classes)
        self.gitlinks = gitlinks
        self.tracked = frozenset(tracked)
        self.code_paths = frozenset(path for path, source in sources.items() if source.code)
        self.tracked_code_paths = self.code_paths & tracked
        self.languages: dict[str, str | None] = {path: source.language for path, source in sources.items()}

    def detected_languages(self) -> dict[str, list[str]]:
        """Group the inventoried source files by their known language."""
        return {
            language: paths for language, paths in partition_languages(self.languages).items()
            if language is not None
        }


class MeasurementUnavailableError(UnsupportedError):
    """The selected language has no driver for a requested measurement."""


def partition_languages[Language: str | None](sources: Mapping[str, Language]) -> dict[Language, list[str]]:
    """Group source paths by their detected language while retaining unclassified inputs."""
    groups: dict[Language, list[str]] = {}
    for path, language in sources.items():
        groups.setdefault(language, []).append(path)
    return groups


def source_languages(root: Path, paths: list[str], classes: dict[str, str]) -> dict[str, str | None]:
    """Return the languages inventory recorded, reading each file when there is no inventory."""
    if not isinstance(classes, InventoryClasses):
        return {path: Source.for_file(root, path).language for path in paths}
    return {path: classes.languages.get(path) for path in paths}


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
            kind = type_name((root / entry.path).lstat().st_mode)
        except OSError as error:
            violations.append(Violation.unreadable(
                entry.path, f"{entry.path}: cannot inspect: {error}",
            ))
            continue
        if kind is not None:
            violations.append(_inventory_violation(
                _UNSUPPORTED_FILE, entry.path,
                f"{entry.path}: unsupported file type {kind} (expected a regular file or symlink)",
            ))
            continue
        kept.append(entry)
    return kept, violations


def _known_names(names: Iterable[str]) -> str:
    return ", ".join(names) or "none"


@dataclass
class _InventoryValidator:
    root: Path
    config: Config
    entries: list[_GitFile]
    violations: list[Violation]
    classes: dict[str, str]
    gitlinks: set[str]
    sources: dict[str, Source] = field(default_factory=dict)

    def validate(self) -> tuple[list[str], InventoryClasses, list[Violation]]:
        files = []
        for entry in self.entries:
            relative = entry.path
            files.append(relative)
            source = Source(None) if entry.gitlink else self._record_source(relative)
            if source is None:
                continue
            name = source.file_class(relative, discovery=self.config.discovery, gitlink=entry.gitlink)
            if name is None:
                self.violations.append(_inventory_violation(
                    _UNCLASSIFIED_FILE, relative,
                    f"{relative}: unclassified (the convention places it in no class; move or rename it)",
                ))
                continue
            self.classes[relative] = name
        modules = self.config.module_dirs
        if modules is not None:
            self._check_module_placement(set(files) - self.gitlinks, modules)
            self.violations.extend(_unused_module_violations(self.entries, self.gitlinks, modules))
        classes = InventoryClasses(
            self.classes, self.sources, _tracked_paths(self.entries), gitlinks=self.gitlinks,
        )
        return files, classes, self.violations

    def _record_source(self, relative: str) -> Source | None:
        try:
            source = Source.of_file(self.root / relative)
        except OSError as error:
            self.violations.append(Violation.unreadable(
                relative, f"{relative}: cannot read shebang: {error}",
            ))
            return None
        self.sources[relative] = source
        return source

    def _check_module_placement(self, paths: set[str], modules: tuple[str, ...]) -> None:
        declared = _known_names(map(repr, modules))
        for relative in _outside_module_paths(paths, modules):
            source = self.sources.get(relative)
            if source is not None and source.code:
                self.violations.append(_inventory_violation(
                    _MISPLACED_CODE, relative,
                    f"{relative}: code file outside declared module directories ({declared})",
                ))


def _outside_module_paths(paths: set[str], modules: tuple[str, ...]) -> list[str]:
    prefixes = tuple(f"{module}/" for module in modules)
    return [path for path in sorted(paths) if not path.startswith(prefixes)]


def _tracked_paths(entries: list[_GitFile]) -> set[str]:
    return {entry.path for entry in entries if entry.mode is not None}


def _unused_module_violations(
    entries: list[_GitFile], gitlinks: set[str], modules: tuple[str, ...]
) -> list[Violation]:
    tracked = _tracked_paths(entries) - gitlinks
    return [
        _inventory_violation(
            _UNUSED_DIRECTORY, module,
            f"module_dirs: unused module directory {module!r} (contains no tracked file)",
        )
        for module in modules
        if not any(path.startswith(f"{module}/") for path in tracked)
    ]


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
        ("inventory: {files} files classified",),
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


def _inventory_outcome(
    files: list[str],
    classes: dict[str, str],
    violations: Sequence[Violation],
    list_class: str | None,
) -> tuple[int, str, tuple[str, ...]]:
    unknown = list_class not in (None, *InventoryClasses.TABLE)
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
            "value": repr(list_class),
            "known": _known_names(sorted(InventoryClasses.TABLE)),
            "violations_lines": violations_lines,
            "listing_lines": listing_lines,
        },
    )


def _size_violation(root: Path, relative: str, max_bytes: int) -> Violation | None:
    try:
        info = (root / relative).lstat()
    except OSError as error:
        return _hygiene_violation(_UNREADABLE_FILE, relative, f"{relative}: cannot measure size: {error}")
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


@dataclass(frozen=True)
class Inventory:
    """Judge the files of one repository by its policy: their classes and hygiene.

    RULES and HYGIENE_RULES name what the two built-in checks report.
    """
    RULES: ClassVar[tuple[str, ...]] = (
        _UNSUPPORTED_FILE, _UNREADABLE_FILE, _UNCLASSIFIED_FILE, _MISPLACED_CODE, _UNUSED_DIRECTORY,
    )
    HYGIENE_RULES: ClassVar[tuple[str, ...]] = (
        _IGNORED_FILE, _UNREADABLE_FILE, _UNSUPPORTED_FILE, _OVERSIZED_FILE, _FORBIDDEN_PATH,
    )

    root: Path
    config: Config

    def classify(self) -> tuple[list[str], InventoryClasses, list[Violation]]:
        """Enumerate and classify repository paths, returning policy violations and class counts."""
        entries, violations = _reject_special_files(self.root, Repository(self.root).entries())
        return _InventoryValidator(
            self.root,
            self.config,
            entries,
            violations,
            {},
            {entry.path for entry in entries if entry.gitlink},
        ).validate()

    def _report(self, list_class: str | None) -> tuple[int, str, tuple[str, ...]]:
        if list_class is not None and list_class not in InventoryClasses.TABLE:
            return _inventory_outcome([], {}, [], list_class)
        files, classes, violations = self.classify()
        return _inventory_outcome(files, classes, violations, list_class)

    def command(self, list_class: str | None = None) -> int:
        """Print inventory results or the selected class's paths and return the CLI status."""
        try:
            status, stream, lines = self._report(list_class)
        except GateError as error:
            status, stream, lines = _inventory_lines("error", {"value": error})
        for line in lines:
            print(line, file=getattr(sys, stream))
        return status

    def hygiene(self) -> _HygieneResult:
        """Check path types, forbidden paths and file sizes against repository policy."""
        repository, config = Repository(self.root), self.config
        try:
            ignored = repository.records(
                ["ls-files", "-z", "-c", "-i", "--exclude-per-directory=.gitignore"],
                "ignored-file enumeration",
            )
            entries = repository.entries()
        except GateError as error:
            return _HygieneResult([], "", error)
        unexpected = [
            _hygiene_violation(_IGNORED_FILE, path, f"tracked file matches ignore rules: {path}")
            for path in ignored
        ]
        if unexpected:
            return _HygieneResult(unexpected, "")
        violations = _size_violations(self.root, entries, config.max_bytes)
        violations.extend(
            _hygiene_violation(_FORBIDDEN_PATH, entry.path, f"forbidden artifact path: {entry.path}")
            for entry in entries if _matches_patterns(entry.path, config.forbidden_paths)
        )
        return _HygieneResult(violations, f"hygiene: {len(entries)} files within {config.max_bytes} bytes")
