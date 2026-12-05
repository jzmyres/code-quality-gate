"""Git churn, change coupling, and change hubs for the repository map."""
from __future__ import annotations

import ast
import re
import time
from collections import Counter
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field, replace
from itertools import combinations
from pathlib import Path
from typing import TypeVar

from . import gate_result, module_graph, policy, ratchet
from .adapter_core import AdapterContext, AdapterDescriptor, PreflightPart
from .change_cost import GIT_DIFF_OPTIONS, NUL_OUTPUT
from .files import GitInspectionError, InventoryClasses, git_argv
from .files import run_git as run_git
from .gate_result import (
    CRAP_ADAPTERS,
    PATH_FIELD,
    SUBJECT_FIELD,
    CheckResult,
    FileChurn,
    FunctionChurn,
    HistoryCoupling,
    HistoryHubStatus,
    HistoryMeasurement,
    HistoryRange,
    HistoryStop,
    HistoryUnavailable,
)
from .json_input import JsonValue, array, mapping
from .json_input import field as json_field
from .policy import INVENTORY, Config, GateError, HistorySpec, ParsedSpec
from .runner import mark_step

HISTORY_DIFF_OPTIONS = (*GIT_DIFF_OPTIONS, "--no-relative", "--no-color")
LOG = [
    "log", "--numstat", *HISTORY_DIFF_OPTIONS, "--first-parent", "--diff-merges=first-parent",
    "--root", "--no-notes", "--no-show-signature", "--format=%x00%H", NUL_OUTPUT,
]
PATCH = [
    "--patch", "--unified=0", *HISTORY_DIFF_OPTIONS, "--inter-hunk-context=0",
    "--src-prefix=a/", "--dst-prefix=b/", "--submodule=short",
]
HUNK = re.compile(rb"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@.*$", re.MULTILINE)
COMMIT = re.compile(rb"(?:[0-9a-f]{40}|[0-9a-f]{64})")
Evidence = TypeVar("Evidence")


@dataclass
class _Churn:
    revisions: int = 0
    added: int = 0
    deleted: int = 0

    def record(self, added: int, deleted: int) -> None:
        self.revisions += 1
        self.added += added
        self.deleted += deleted

    def report(self) -> FileChurn:
        return FileChurn(revisions=self.revisions, added=self.added, deleted=self.deleted)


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


def _file_churn(commits: list[_Commit], hubs: Counter[str] | None) -> dict[str, FileChurn]:
    files: dict[str, _Churn] = {}
    for commit in commits:
        for path, counts in commit.files.items():
            files.setdefault(path, _Churn()).record(*(counts or (0, 0)))
    report: dict[str, FileChurn] = {}
    for path in sorted(files):
        row = files[path].report()
        if hubs is not None:
            row["cross_module_changes"] = hubs[path]
        report[path] = row
    return report


def _shared_revisions(
    commits: list[_Commit], revisions: Counter[str], minimum: int,
) -> Counter[tuple[str, str]]:
    candidates = {path for path, count in revisions.items() if count >= minimum}
    return Counter(
        pair for commit in commits for pair in combinations(sorted(commit.files.keys() & candidates), 2)
    )


def _eligible_commits(commits: list[_Commit], maximum: int) -> list[_Commit]:
    return [commit for commit in commits if len(commit.files) <= maximum]


def _cross_module_changes(commits: list[_Commit], owners: Mapping[str, str]) -> Counter[str]:
    changes: Counter[str] = Counter()
    for commit in commits:
        modules = {owners[path] for path in commit.files if path in owners}
        if len(modules) > 1:
            changes.update(commit.files.keys())
        elif modules:
            changes.update(commit.files.keys() - owners.keys())
    return changes


def _coupling(eligible: list[_Commit], spec: HistorySpec) -> list[HistoryCoupling]:
    revisions: Counter[str] = Counter()
    for commit in eligible:
        revisions.update(commit.files.keys())
    shared = _shared_revisions(eligible, revisions, spec.min_revs)
    pairs: list[HistoryCoupling] = []
    for (left, right), count in sorted(shared.items()):
        if count < spec.min_shared_revs:
            continue
        degree = 200 * count // (revisions[left] + revisions[right])
        if degree >= spec.min_coupling:
            pairs.append(HistoryCoupling(left=left, right=right, shared_revisions=count, degree=degree))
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


def _patch_path(header: bytes) -> str:
    """Decode a patch path, including Git's trailing tab on paths with spaces."""
    path = header.removesuffix(b"\t")
    if path.startswith(b'"'):
        path = ast.literal_eval("b" + path.decode("ascii"))
    if not path.startswith((b"a/", b"b/")):
        raise ValueError("invalid diff path")
    return path[2:].decode("utf-8", "surrogateescape")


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
    path = _patch_path(old if deleted else new[4:])
    return path, _Patch(_parse_hunks(diff), deleted=deleted)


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
    mark_step(command)
    result = run_git(root, args, command)
    try:
        return parse(result.stdout)
    except (ValueError, SyntaxError) as error:
        raise GitInspectionError(f"{command}: invalid output: {error}", git_argv(root, *args)) from error


@dataclass
class _FunctionHistory:
    path: str
    subject: str
    start_line: int
    end_line: int
    start: int
    end: int
    churn: _Churn = field(default_factory=_Churn)
    stopped: HistoryStop | None = None

    def report(self) -> FunctionChurn:
        return FunctionChurn(
            path=self.path, subject=self.subject, start_line=self.start_line, end_line=self.end_line,
            revisions=self.churn.revisions, added=self.churn.added, deleted=self.churn.deleted,
            stopped=self.stopped,
        )


def _read_subject(value: JsonValue) -> _FunctionHistory:
    row = mapping(value, "function measurement")
    path = json_field(row[PATH_FIELD], str, PATH_FIELD)
    subject = json_field(row[SUBJECT_FIELD], str, SUBJECT_FIELD)
    start = json_field(row["start_line"], int, "start_line")
    end = json_field(row["end_line"], int, "end_line")
    return _FunctionHistory(path, subject, start, end, start, end)


def _subjects(results: Iterable[CheckResult]) -> dict[str, list[_FunctionHistory]]:
    subjects = {}
    for check in results:
        if check.adapter not in CRAP_ADAPTERS or check.measurement is None:
            continue
        for value in array(check.measurement.get("function_measurements", []), "function measurements"):
            row = _read_subject(value)
            subjects[row.path, row.start_line, row.end_line, row.subject] = row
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


def _added_span(hunks: list[_Hunk], start: int, end: int) -> tuple[bytes, ...]:
    for hunk in hunks:
        offset = start - hunk.new_start
        if 0 <= offset and end < hunk.new_start + len(hunk.added):
            return hunk.added[offset:offset + end - start + 1]
    return ()


def _removed_spans(hunks: list[_Hunk], span: tuple[bytes, ...]) -> list[int]:
    return [
        hunk.old_start + index
        for hunk in hunks
        for index in range(len(hunk.removed) - len(span) + 1)
        if hunk.removed[index:index + len(span)] == span
    ]


def _moved_span(hunks: list[_Hunk], start: int, end: int) -> int | None:
    span = _added_span(hunks, start, end)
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
    function.stopped = HistoryStop(commit=commit, reason="range replaced whole")


def _walk_patch(function: _FunctionHistory, patch: _Patch, commit: str | None) -> None:
    start, end = function.start, function.end
    counts = _touched_lines(patch.hunks, start, end)
    if patch.deleted:
        function.stopped = HistoryStop(commit=commit, reason="file deleted")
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
    args = ["diff", *PATCH, revision, *_pathspecs(paths)]
    return _git_output(root, args, lambda log_bytes: _parse_patches(b"\n" + log_bytes))


def _historical_patches(root: Path, commits: list[_Commit], paths: set[str]) -> list[dict[str, _Patch]]:
    args = [
        "log", *PATCH, "--no-walk=unsorted", "--full-history", "--root",
        "--diff-merges=first-parent", "--no-notes", "--no-show-signature", "--format=%x00%H",
        *(commit.sha for commit in commits), *_pathspecs(paths),
    ]
    return _git_output(root, args, lambda log_bytes: _parse_patch_log(log_bytes, commits, paths))


def _walk_commit(
    commit: _Commit, patches: dict[str, _Patch], subjects: dict[str, list[_FunctionHistory]],
) -> None:
    for path in commit.files.keys() & subjects.keys():
        patch = patches.get(path)
        for row in subjects[path]:
            if row.stopped is None:
                _walk_function(row, commit, patch)


def _walk_function(row: _FunctionHistory, commit: _Commit, patch: _Patch | None) -> None:
    if commit.files[row.path] is None:
        row.stopped = HistoryStop(commit=commit.sha, reason="binary change has no line mapping")
    elif patch is not None:
        _walk_patch(row, patch, commit.sha)


def _align_worktree(root: Path, revision: str, subjects: dict[str, list[_FunctionHistory]]) -> None:
    working = _working_patches(root, revision, set(subjects))
    for path in working.keys() & subjects.keys():
        for row in subjects[path]:
            _walk_patch(row, working[path], None)


def _walk_history(root: Path, commits: list[_Commit], subjects: dict[str, list[_FunctionHistory]]) -> None:
    paths = set(subjects)
    relevant = [commit for commit in commits if not commit.files.keys().isdisjoint(paths)]
    if not relevant:
        return
    patches = _historical_patches(root, relevant, paths)
    for commit, patch in zip(relevant, patches, strict=True):
        _walk_commit(commit, patch, subjects)


def _function_churn(
    root: Path, commits: list[_Commit], results: Iterable[CheckResult],
) -> list[FunctionChurn]:
    subjects = _subjects(results)
    if not subjects:
        return []
    _align_worktree(root, commits[0].sha, subjects)
    _walk_history(root, commits, subjects)
    return [row.report() for rows in subjects.values() for row in rows]


def _measure(
    root: Path, spec: HistorySpec, revision: str, results: Iterable[CheckResult],
    *, owners: Mapping[str, str],
) -> HistoryMeasurement:
    args = [*LOG, f"--max-count={spec.commits}", revision, "--"]
    commits = _git_output(root, args, lambda log_bytes: _parse_log(log_bytes, spec.commits))
    eligible = _eligible_commits(commits, spec.max_changeset_size)
    hub: HistoryHubStatus = {"status": "measured"}
    counts = None
    if owners:
        counts = _cross_module_changes(eligible, owners)
    else:
        hub = {"status": "not measured", "reason": "module ownership is unavailable"}
    return HistoryMeasurement(
        status="measured",
        range=HistoryRange(newest=commits[0].sha, oldest=commits[-1].sha, commits=len(commits)),
        follow_renames=False,
        files=_file_churn(commits, counts),
        hub=hub,
        functions=_function_churn(root, commits, results),
        coupling=_coupling(eligible, spec),
        skipped_large_changesets=len(commits) - len(eligible),
    )


def measure(
    root: Path, spec: HistorySpec | None, revision: str | None, results: Iterable[CheckResult],
    *, owners: Mapping[str, str] | None = None,
) -> HistoryMeasurement | HistoryUnavailable:
    """Measure churn and hubs, deriving ownership from the survey inventory when omitted."""
    if spec is None:
        return HistoryUnavailable(status="not measured", reason="the policy declares no [history]")
    results = tuple(results)
    if owners is None:
        owners = _survey_owners(results)
    try:
        return _measure(root, spec, revision or "HEAD", results, owners=owners)
    except GitInspectionError as error:
        return HistoryUnavailable(status="not measured", reason=str(error), command=error.argv)


def _survey_owners(results: Iterable[CheckResult]) -> dict[str, str]:
    for result in results:
        if result.id == INVENTORY and result.measurement is not None:
            paths = (
                json_field(mapping(row, "survey inventory row")[PATH_FIELD], str, PATH_FIELD)
                for row in array(result.measurement[INVENTORY], "survey inventory")
            )
            return gate_result.derive_module_owners(paths)
    return {}


def history_owners(config: Config, files: list[str], classes: dict[str, str]) -> dict[str, str]:
    """Resolve the recorded or derived module owners from the run's inventory."""
    if not isinstance(classes, InventoryClasses):
        return {}
    if config.modules_declared:
        owners, _ = module_graph.resolve_ownership(config.modules, files, classes.code_paths)
        return owners
    return gate_result.derive_module_owners(classes.code_paths)


@dataclass(frozen=True)
class _ChangeHubSpec:
    minimum: int


_MIN_CROSS_MODULE_CHANGES = "min_cross_module_changes"


def _change_hub_spec(raw: policy.RawTable, root: Path, path: Path, key: str) -> ParsedSpec:
    ceiling = policy.zero_ceiling_spec(raw, path, key, "change-hub/1")
    minimum = policy.integer(
        raw, _MIN_CROSS_MODULE_CHANGES, path, f"{key}.{_MIN_CROSS_MODULE_CHANGES}",
        bounds=policy.IntegerBounds(minimum=1),
    )
    return replace(ceiling, spec=_ChangeHubSpec(minimum), baseline=policy.baseline_path(raw, root, path, key))


def _hub_findings(report: gate_result.HistoryMeasurement, minimum: int) -> list[ratchet.Finding]:
    findings = []
    for path, row in report["files"].items():
        count = row["cross_module_changes"]
        if count >= minimum:
            findings.append(ratchet.Finding(
                subject=path, value=1, location=path,
                measurement={gate_result.CROSS_MODULE_CHANGES: count, _MIN_CROSS_MODULE_CHANGES: minimum},
            ))
    return findings


def _run_change_hub(context: AdapterContext) -> gate_result.CheckResult:
    start = time.monotonic()
    check = context.check
    spec = check.spec
    assert isinstance(spec, _ChangeHubSpec)
    owners = history_owners(context.config, context.inventory_files, context.classes)
    report = measure(context.root, context.config.history, None, (), owners=owners)
    if report["status"] == "not measured":
        return gate_result.ratchet_error(check, start, context.prefix, GateError(report["reason"]))
    if report["hub"]["status"] == "not measured":
        return gate_result.ratchet_error(check, start, context.prefix, GateError(report["hub"]["reason"]))
    findings = _hub_findings(report, spec.minimum)
    return gate_result.finish_ratchet(
        check, context.prefix, start, f"{len(findings)} change hubs",
        record=gate_result.RatchetRecord(
            findings=findings, entries=gate_result.load_check_baseline(check), domain=ratchet.Domain.all(),
            measurement=gate_result.measurement_payload({"value": len(findings)}),
        ),
    )


CHANGE_HUB_ADAPTER = AdapterDescriptor(
    policy.AdapterName.CHANGE_HUB, (_MIN_CROSS_MODULE_CHANGES, "baseline"), _change_hub_spec, _run_change_hub,
    runs_suite=False, measures="history", preflight=PreflightPart.WHOLE, layer=policy.ARCHITECTURE_LAYER,
)
