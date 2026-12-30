"""Git churn and change coupling for the repository map."""
from __future__ import annotations

import ast
import re
from collections import Counter
from collections.abc import Callable, Iterable, Sized
from dataclasses import dataclass, field
from itertools import combinations
from pathlib import Path
from typing import TypedDict, TypeVar

from .adapter_core import AdapterContext
from .files import GitInspectionError, Repository
from .gate_result import CheckResult, Measurement, measurement_payload, ResultField
from .json_input import array, mapping
from .json_input import field as json_field
from .policy import Config
from .thresholds import Finding
from .runner import CheckDeadline

LOG = [
    "log", *Repository.NUMSTAT, "--first-parent", "--diff-merges=first-parent",
    "--root", "--no-notes", "--no-show-signature", "--format=%x00%H",
]
HUNK = re.compile(rb"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@.*$", re.MULTILINE)
COMMIT = re.compile(rb"(?:[0-9a-f]{40}|[0-9a-f]{64})")
Evidence = TypeVar("Evidence")


class _FileChurn(TypedDict):
    """Count file revisions and changed lines."""
    revisions: int
    added: int
    deleted: int


class _Stop(TypedDict):
    """Record where function history could no longer follow a line range."""
    commit: str | None
    reason: str


class _FunctionChurn(TypedDict):
    """Locate a function and report its churn and tracing limit."""
    path: str
    subject: str
    start_line: int
    end_line: int
    revisions: int
    added: int
    deleted: int
    stopped: _Stop | None


class _Range(TypedDict):
    """Locate the endpoints of the measured first-parent history."""
    newest: str
    oldest: str
    commits: int


class _Coupling(TypedDict):
    """Record two paths and how often their revisions coincide."""
    left: str
    right: str
    shared_revisions: int
    degree: int


@dataclass
class _Churn:
    revisions: int = 0
    added: int = 0
    deleted: int = 0

    def record(self, added: int, deleted: int) -> None:
        self.revisions += 1
        self.added += added
        self.deleted += deleted

    def report(self) -> _FileChurn:
        return _FileChurn(revisions=self.revisions, added=self.added, deleted=self.deleted)


@dataclass(frozen=True)
class _Commit:
    sha: str
    files: dict[str, tuple[int, int] | None]


def _parse_numstat(row: bytes) -> tuple[str, tuple[int, int] | None]:
    added, deleted, path = row.split(b"\t", 2)
    if not path:
        raise ValueError("missing numstat path")
    name = path.decode("utf-8", "surrogateescape")
    if added == deleted == b"-":
        return name, None
    if not added.isdigit() or not deleted.isdigit():
        raise ValueError("invalid numstat counts")
    return name, (int(added), int(deleted))


def _parse_commit(record: bytes) -> _Commit:
    sha, _, stats = record.partition(b"\0\n")
    if not COMMIT.fullmatch(sha):
        raise ValueError("invalid commit ID")
    rows = stats.split(b"\0") if stats else []
    files = dict(_parse_numstat(row) for row in rows)
    if len(files) != len(rows):
        raise ValueError("duplicate numstat path")
    return _Commit(sha.decode("ascii"), files)


def _parse_log(log_bytes: bytes, limit: int) -> list[_Commit]:
    records = log_bytes.removeprefix(b"\0").removesuffix(b"\0")
    if len(log_bytes) - len(records) != 2:
        raise ValueError("missing or malformed commit records")
    commits = [_parse_commit(row) for row in records.split(b"\0\0")]
    count = len(commits)
    if count > limit or len({commit.sha for commit in commits}) != count:
        raise ValueError("unexpected commit count or duplicate commit")
    return commits


def _eligible_commits(commits: list[_Commit], maximum: int) -> list[_Commit]:
    return [commit for commit in commits if len(commit.files) <= maximum]


def _shared_revisions(
    commits: list[_Commit], revisions: Counter[str], minimum: int,
) -> Counter[tuple[str, str]]:
    candidates = {path for path, count in revisions.items() if count >= minimum}
    return Counter(
        pair for commit in commits for pair in combinations(sorted(commit.files.keys() & candidates), 2)
    )


def _coupling(
    eligible: list[_Commit], *, min_revs: int, min_shared_revs: int, min_coupling: int,
) -> list[_Coupling]:
    revisions: Counter[str] = Counter()
    for commit in eligible:
        revisions.update(commit.files.keys())
    shared = _shared_revisions(eligible, revisions, min_revs)
    pairs: list[_Coupling] = []
    for (left, right), count in sorted(shared.items()):
        if count < min_shared_revs:
            continue
        degree = 200 * count // (revisions[left] + revisions[right])
        if degree >= min_coupling:
            pairs.append(_Coupling(left=left, right=right, shared_revisions=count, degree=degree))
    return pairs


@dataclass(frozen=True)
class _Hunk:
    old_start: int
    removed: tuple[bytes, ...]
    new_start: int
    added: tuple[bytes, ...]

    @property
    def boundary(self) -> int:
        return self.new_start + (not self.added)


@dataclass(frozen=True)
class _Patch:
    hunks: list[_Hunk]
    deleted: bool = field(kw_only=True)
    type_changed: bool = field(default=False, kw_only=True)


def _hunk_lines(lines: list[bytes], prefix: bytes) -> tuple[bytes, ...]:
    return tuple(line[1:] for line in lines if line.startswith(prefix))


def _hunk(header: re.Match[bytes], body: bytes) -> _Hunk:
    old, old_count, new, new_count = header.groups()
    lines = body.split(b"\n")
    removed = _hunk_lines(lines, b"-")
    added = _hunk_lines(lines, b"+")
    if (len(removed), len(added)) != (int(old_count or b"1"), int(new_count or b"1")):
        raise ValueError("invalid unified diff hunk counts")
    return _Hunk(int(old), removed, int(new), added)


def _parse_hunks(diff: bytes) -> list[_Hunk]:
    headers = list(HUNK.finditer(diff))
    if not headers or headers[0].start() != 0:
        raise ValueError("missing unified diff hunks")
    ends = [header.start() for header in headers[1:]] + [len(diff)]
    return [_hunk(header, diff[header.end():end]) for header, end in zip(headers, ends, strict=True)]


def _parse_file_patch(block: bytes) -> tuple[str, _Patch]:
    old, new, diff = block.split(b"\n", 2)
    if not new.startswith(b"+++ "):
        raise ValueError("missing unified diff header")
    deleted = new == b"+++ /dev/null"
    header = old if deleted else new[4:]
    path_bytes = header.removesuffix(b"\t")
    if path_bytes.startswith(b'"'):
        path_bytes = ast.literal_eval("b" + path_bytes.decode("ascii", "backslashreplace"))
    if not path_bytes.startswith((b"a/", b"b/")):
        raise ValueError("invalid diff path")
    return path_bytes[2:].decode("utf-8", "surrogateescape"), _Patch(_parse_hunks(diff), deleted=deleted)


def _file_type_change(previous: _Patch, replacement: _Patch) -> _Patch:
    if not previous.deleted or replacement.deleted:
        raise ValueError("duplicate unified diff path")
    (old,) = previous.hunks
    (new,) = replacement.hunks
    return _Patch(
        [_Hunk(old.old_start, old.removed, new.new_start, new.added)], deleted=False, type_changed=True
    )


def _parse_patches(patch_bytes: bytes) -> dict[str, _Patch]:
    header, *blocks = patch_bytes.split(b"\ndiff --git ")
    if header.strip():
        raise ValueError("invalid unified diff")
    files: dict[str, _Patch] = {}
    for block in blocks:
        _, _, body = block.partition(b"\n--- ")
        if body:
            path, patch = _parse_file_patch(body)
            previous = files.get(path)
            files[path] = patch if previous is None else _file_type_change(previous, patch)
    return files


def _patches_for_commit(patch_bytes: bytes, commit: _Commit, paths: set[str]) -> dict[str, _Patch]:
    """Check that changed text has hunks, regardless of Git's numstat diff context."""
    patches = _parse_patches(patch_bytes)
    for path in commit.files.keys() & paths:
        counts = commit.files[path]
        if counts and any(counts) and path not in patches:
            raise ValueError(f"{commit.sha}: missing diff hunks for {path!r}")
    return patches


def _parse_patch_log(log_bytes: bytes, commits: list[_Commit], paths: set[str]) -> list[dict[str, _Patch]]:
    header, *records = log_bytes.split(b"\0")
    if header or len(records) != len(commits):
        raise ValueError("unexpected patch record count")
    patches = []
    for record, commit in zip(records, commits, strict=True):
        sha, _, patch = record.partition(b"\n")
        if sha.decode("ascii") != commit.sha:
            raise ValueError("unexpected commit ID in patch log")
        patches.append(_patches_for_commit(patch, commit, paths))
    return patches


def _git_output(root: Path, args: list[str], parse: Callable[[bytes], Evidence]) -> Evidence:
    command = "git " + " ".join(args[:3])
    CheckDeadline.mark(command)
    result = Repository(root).run(args, command)
    try:
        return parse(result.stdout)
    except (ValueError, SyntaxError) as error:
        raise GitInspectionError(f"{command}: invalid output: {error}", list(result.argv)) from error


@dataclass
class _FunctionHistory:
    path: str
    subject: str
    start_line: int
    end_line: int
    start: int
    end: int
    churn: _Churn = field(default_factory=_Churn)
    stopped: _Stop | None = None

    def report(self) -> _FunctionChurn:
        return _FunctionChurn(
            path=self.path, subject=self.subject, start_line=self.start_line, end_line=self.end_line,
            revisions=self.churn.revisions, added=self.churn.added, deleted=self.churn.deleted,
            stopped=self.stopped,
        )


def _subjects(results: Iterable[CheckResult]) -> dict[str, list[_FunctionHistory]]:
    subjects = {}
    for check in results:
        if not check.coverage_scored_functions or check.measurement is None:
            continue
        for value in array(check.measurement.get("function_measurements", []), "function measurements"):
            row = mapping(value, "function measurement")
            path = json_field(row[ResultField.PATH], str, ResultField.PATH)
            subject = json_field(row[ResultField.SUBJECT], str, ResultField.SUBJECT)
            start = json_field(row["start_line"], int, "start_line")
            end = json_field(row["end_line"], int, "end_line")
            entry = _FunctionHistory(path, subject, start, end, start, end)
            subjects[entry.path, entry.start_line, entry.end_line, entry.subject] = entry
    files: dict[str, list[_FunctionHistory]] = {}
    for key in sorted(subjects):
        entry = subjects[key]
        files.setdefault(entry.path, []).append(entry)
    return files


def _overlap(start: int, end: int, first: int, size: int) -> int:
    return max(0, min(end + 1, first + size) - max(start, first))


def _touches(hunk: _Hunk, start: int, end: int) -> bool:
    if not hunk.added:
        return start < hunk.boundary <= end
    return bool(_overlap(start, end, hunk.new_start, len(hunk.added)))


def _map_line(line: int, hunks: list[_Hunk], *, start: bool) -> int:
    offset = 0
    for hunk in hunks:
        if line < hunk.boundary:
            break
        old_count, new_count = len(hunk.removed), len(hunk.added)
        if line < hunk.new_start + new_count:
            if old_count:
                return hunk.old_start if start else hunk.old_start + old_count - 1
            return hunk.old_start + int(start)
        offset += old_count - new_count
    return line + offset


def _touched_lines(hunks: list[_Hunk], start: int, end: int) -> tuple[int, int] | None:
    touched = [hunk for hunk in hunks if _touches(hunk, start, end)]
    if not touched:
        return None
    added = sum(_overlap(start, end, h.new_start, len(h.added)) for h in touched)
    deleted = sum(len(h.removed) for h in touched)
    return added, deleted


def _removed_spans(hunks: list[_Hunk], span: tuple[bytes, ...]) -> list[int]:
    return [
        hunk.old_start + index
        for hunk in hunks
        for index in range(len(hunk.removed) - len(span) + 1)
        if hunk.removed[index:index + len(span)] == span
    ]


def _moved_span(hunks: list[_Hunk], start: int, end: int) -> int | None:
    span: tuple[bytes, ...] = ()
    for hunk in hunks:
        offset = start - hunk.new_start
        if 0 <= offset and end < hunk.new_start + len(hunk.added):
            span = hunk.added[offset:offset + end - start + 1]
            break
    matches = _removed_spans(hunks, span) if span else []
    return matches[0] if len(matches) == 1 else None


def _map_whole_span(function: _FunctionHistory, patch: _Patch, commit: str | None,
                    counts: tuple[int, int]) -> None:
    moved = None if patch.type_changed else _moved_span(patch.hunks, function.start, function.end)
    if moved is not None:
        function.end = moved + function.end - function.start
        function.start = moved
        return
    if commit is not None:
        function.churn.record(*counts)
    function.stopped = _Stop(commit=commit, reason="range replaced whole")


def _walk_patch(function: _FunctionHistory, patch: _Patch, commit: str | None) -> None:
    start, end = function.start, function.end
    counts = _touched_lines(patch.hunks, start, end)
    if patch.deleted:
        function.stopped = _Stop(commit=commit, reason="file deleted")
        return
    if counts is not None:
        if counts[0] == end - start + 1:
            _map_whole_span(function, patch, commit, counts)
            return
        if commit is not None:
            function.churn.record(*counts)
    function.start = _map_line(start, patch.hunks, start=True)
    function.end = _map_line(end, patch.hunks, start=False)


def _pathspecs(paths: set[str]) -> list[str]:
    return ["--", *(f":(top,literal){path}" for path in sorted(paths))]


def _working_patches(root: Path, revision: str, paths: set[str]) -> dict[str, _Patch]:
    args = ["diff", *Repository.PATCH, revision, *_pathspecs(paths)]
    return _git_output(root, args, lambda log_bytes: _parse_patches(b"\n" + log_bytes))


@dataclass(frozen=True)
class Change:
    """Determine which source subjects intersect an edit, including a deletion within a definition."""

    paths: frozenset[str]
    patches: dict[str, _Patch]

    @classmethod
    def read(cls, context: AdapterContext, subjects: Sized) -> Change | None:
        """Read one working diff for a narrowed preflight with measured subjects."""
        if not context.preflight or not context.changed_only or not subjects:
            return None
        base = context.base_override.base
        assert base is not None
        paths = context.changed_paths
        return cls(paths, _working_patches(context.root, base.commit, set(paths)))

    def partition[Subject](
        self, rows: list[Subject], affected: Callable[[Subject], bool], identity: Callable[[Subject], str],
    ) -> tuple[list[Subject], list[str]]:
        """Keep whole subjects for judgment and report the identities measured beside them."""
        judged: list[Subject] = []
        outside: list[str] = []
        for row in rows:
            if affected(row):
                judged.append(row)
            else:
                outside.append(identity(row))
        return judged, outside

    def affects(self, finding: Finding) -> bool:
        """Judge a group whole when its locations are incomplete or any copy intersects the edit."""
        return not finding.locations or any(
            self.touches(site.path, site.start_line, site.end_line) for site in finding.locations
        )

    def touches(self, path: str, start: int, end: int) -> bool:
        """Judge an untracked or unmapped file whole when it has no usable patch."""
        if path not in self.paths:
            return False
        patch = self.patches.get(path)
        return patch is None or any(_touches(hunk, start, end) for hunk in patch.hunks)


def _walk_commit(
    commit: _Commit, patches: dict[str, _Patch], subjects: dict[str, list[_FunctionHistory]],
) -> None:
    for path in commit.files.keys() & subjects.keys():
        patch = patches.get(path)
        for row in subjects[path]:
            if row.stopped is None:
                if commit.files[row.path] is None:
                    row.stopped = _Stop(commit=commit.sha, reason="binary change has no line mapping")
                elif patch is not None:
                    _walk_patch(row, patch, commit.sha)


def _walk_history(root: Path, commits: list[_Commit], subjects: dict[str, list[_FunctionHistory]]) -> None:
    paths = set(subjects)
    relevant = [commit for commit in commits if not commit.files.keys().isdisjoint(paths)]
    if not relevant:
        return
    args = [
        "log", *Repository.PATCH, "--no-walk=unsorted", "--full-history", "--root",
        "--diff-merges=first-parent", "--no-notes", "--no-show-signature", "--format=%x00%H",
        *(commit.sha for commit in relevant), *_pathspecs(paths),
    ]
    patches = _git_output(root, args, lambda log_bytes: _parse_patch_log(log_bytes, relevant, paths))
    for commit, patch in zip(relevant, patches, strict=True):
        _walk_commit(commit, patch, subjects)


def _function_churn(
    root: Path, commits: list[_Commit], results: Iterable[CheckResult],
) -> list[_FunctionChurn]:
    subjects = _subjects(results)
    if not subjects:
        return []
    working = _working_patches(root, commits[0].sha, set(subjects))
    for path in working.keys() & subjects.keys():
        for row in subjects[path]:
            _walk_patch(row, working[path], None)
    _walk_history(root, commits, subjects)
    return [row.report() for rows in subjects.values() for row in rows]


def _measure(config: Config, revision: str, results: Iterable[CheckResult]) -> Measurement:
    root, spec = config.root, config.history
    args = [*LOG, f"--max-count={spec.commits}", revision, "--"]
    commits = _git_output(root, args, lambda log_bytes: _parse_log(log_bytes, spec.commits))
    eligible = _eligible_commits(commits, spec.max_changeset_size)
    files: dict[str, _Churn] = {}
    for commit in commits:
        for path, counts in commit.files.items():
            files.setdefault(path, _Churn()).record(*(counts or (0, 0)))
    return measurement_payload({
        "status": "measured",
        "range": _Range(newest=commits[0].sha, oldest=commits[-1].sha, commits=len(commits)),
        "parents": "first-parent",
        "follow_renames": False,
        "files": {path: files[path].report() for path in sorted(files)},
        "functions": _function_churn(root, commits, results),
        "coupling": _coupling(
            eligible, min_revs=spec.min_revs, min_shared_revs=spec.min_shared_revs,
            min_coupling=spec.min_coupling,
        ),
        "skipped_large_changesets": len(commits) - len(eligible),
    })


def measure(
    config: Config, revision: str | None, results: Iterable[CheckResult],
) -> Measurement:
    """Measure file churn, function churn, and change coupling."""
    try:
        return _measure(config, revision or "HEAD", results)
    except GitInspectionError as error:
        return {"status": "not measured", "reason": str(error), "command": error.argv}
