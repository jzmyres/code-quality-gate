"""Record the question each subprocess answers and report repeated questions."""
from __future__ import annotations

import contextlib
import hashlib
import json
import os
import re
import stat
import time
from collections import defaultdict
from contextvars import ContextVar
from dataclasses import dataclass
from pathlib import Path
from typing import Iterator, Mapping, Sequence, TypedDict

from .json_input import JsonObject, JsonValue, array, field, load_json, mapping, optional_field
from .policy import UsageError

_LEDGER = "command-ledger"
_SHARED_ANSWER = "command-answers"
_REPEATED_LIMIT = 10
_QUESTION_KIND = "question"
_COMMAND_KIND = "command"
_TEMP_COMPONENT = re.compile(r"qg-[A-Za-z0-9_.-]+-[A-Za-z0-9_]{8}(?![A-Za-z0-9_.])")
_TEMP_FROM_RUN = re.compile(
    r"(?<=<run>/)(?:tmp[A-Za-z0-9_]{8}|[A-Za-z0-9_.]+-[A-Za-z0-9_]{8})(?=/|\s|\"|'|$)"
)
_TEMP_SIBLING = re.compile(
    r"(?:tmp[A-Za-z0-9_]{8}|[A-Za-z0-9_.]+-[A-Za-z0-9_]{8})(?=/|\s|\"|'|$)"
)
_STAT_IDENTITY = tuple[int, int, int, int]


class _QuestionFile(TypedDict):
    path: str
    kind: str
    sha256: str
    bytes: int


class _QuestionRecord(TypedDict):
    program: str
    tool: str | None
    tool_sha256: str | None
    arguments: list[str]
    folder: str
    input: str | None
    input_bytes: int
    files: list[_QuestionFile]


@dataclass(frozen=True)
class Question:
    """Hold a question's stable key, published record and owning run root."""

    root: Path
    key: str
    record: _QuestionRecord


class _RepeatedQuestion(TypedDict):
    program: str
    tool: str | None
    tool_sha256: str | None
    arguments: list[str]
    folder: str
    input: str | None
    input_bytes: int
    files: list[_QuestionFile]
    count: int
    seconds: float
    checks: list[str]


class _CommandReport(TypedDict):
    seconds: float
    question_seconds: float
    repeated_seconds: float
    repeated: list[_RepeatedQuestion]
    other_seconds: float


@dataclass(frozen=True)
class _Entry:
    key: str
    question: _QuestionRecord
    check: str | None
    started_ns: int
    order: int
    seconds: float
    stateful: bool
    pid: int


_root: ContextVar[Path | None] = ContextVar("run_ledger_root", default=None)
_sharing: ContextVar[bool] = ContextVar("run_ledger_sharing", default=False)
_stateful: ContextVar[int] = ContextVar("run_ledger_stateful", default=0)
_temporary: ContextVar[dict[str, str] | None] = ContextVar("run_ledger_temporary", default=None)
_sequence: ContextVar[dict[int, int] | None] = ContextVar("run_ledger_sequence", default=None)
_file_digests: dict[tuple[str, *_STAT_IDENTITY], str] = {}


def _sha256(content: bytes) -> str:
    return hashlib.sha256(content).hexdigest()


def _stat_identity(info: os.stat_result) -> _STAT_IDENTITY:
    return info.st_mode, info.st_size, info.st_mtime_ns, info.st_ino


def _file_digest(path: str) -> tuple[str, int] | None:
    try:
        info = os.stat(path)
    except OSError as error:
        raise UsageError(f"{path}: cannot inspect command input: {error}") from error
    if not stat.S_ISREG(info.st_mode):
        return None
    identity = _stat_identity(info)
    key = (path, *identity)
    digest = _file_digests.get(key)
    if digest is None:
        try:
            content = Path(path).read_bytes()
        except OSError as error:
            raise UsageError(f"{path}: cannot read command input: {error}") from error
        digest = _sha256(content)
        _file_digests[key] = digest
        return digest, len(content)
    return digest, info.st_size


def _tree_digest(path: Path) -> tuple[str, int]:
    digest = hashlib.sha256()
    total = 0
    for root, directories, files in os.walk(path, onerror=_raise_walk_error):
        directories.sort()
        files.sort()
        current = Path(root)
        relative_root = current.relative_to(path).as_posix()
        for name in (*directories, *files):
            relative = name if relative_root == "." else f"{relative_root}/{name}"
            line, size = _tree_entry(current / name, relative)
            total += size
            digest.update(json.dumps(line, ensure_ascii=False, separators=(",", ":")).encode("utf-8"))
            digest.update(b"\n")
    return digest.hexdigest(), total


def _tree_entry(entry: Path, relative: str) -> tuple[tuple[str, ...], int]:
    if entry.is_symlink():
        return ("link", relative, os.readlink(entry)), 0
    if entry.is_dir():
        return ("dir", relative), 0
    file_digest = _file_digest(str(entry))
    if file_digest is None:
        return ("nonregular", relative), 0
    return ("file", relative, file_digest[0]), file_digest[1]


def _raise_walk_error(error: OSError) -> None:
    raise error


def _normalize_text(text: str, root: Path) -> str:
    mappings = _temporary.get() or {}
    result = text
    for actual in sorted(mappings, key=len, reverse=True):
        result = result.replace(actual, mappings[actual])
    result = result.replace(str(root), "<run>")
    result = _TEMP_COMPONENT.sub(_normalize_component, result)
    result = _TEMP_FROM_RUN.sub(_normalize_component, result)
    raw_parent = str(root.parent) + "/"
    parent = _TEMP_FROM_RUN.sub(
        _normalize_component, _TEMP_COMPONENT.sub(_normalize_component, raw_parent),
    )
    if parent in result:
        prefix, _, tail = result.partition(parent)
        result = prefix + parent + _TEMP_SIBLING.sub(_normalize_component, tail)
    return result


def _normalize_component(match: re.Match[str]) -> str:
    value = match.group(0)
    return "tmp*" if value.startswith("tmp") else value[:-8] + "*"


def _active_root_or_cwd() -> Path:
    root = _root.get()
    return root if root is not None else Path.cwd()


def _tool_search_directories(
    program: str, env: Mapping[str, str] | Path | None,
) -> list[str]:
    if "/" in program:
        return [""]
    if isinstance(env, Mapping):
        return os.get_exec_path(env)
    return os.get_exec_path(None)


def _resolve_tool_path(
    program: str, cwd: str | None, env: Mapping[str, str] | Path | None,
) -> str | None:
    directory = cwd or ""
    for entry in _tool_search_directories(program, env):
        candidate = os.path.join(directory, entry, program)
        if os.path.isfile(candidate) and os.access(candidate, os.X_OK):
            return os.path.abspath(candidate)
    return None


def _tool_identity(
    program: str, cwd: str | None, env: Mapping[str, str] | Path | None,
) -> tuple[str | None, str | None]:
    selected = _resolve_tool_path(program, cwd, env)
    if selected is None:
        return None, None
    file_digest = _file_digest(selected)
    if file_digest is None:
        raise UsageError(f"{selected}: expected a regular command program")
    root = _active_root_or_cwd()
    normalized = _normalize_text(selected, root)
    payload = f"{normalized}:{file_digest[0]}".encode("utf-8")
    return normalized, _sha256(payload)


def _under_root(path: Path, root: Path) -> bool:
    try:
        path.resolve().relative_to(root)
    except (OSError, ValueError):
        return False
    return True


def _is_temporary_path(text: str, root: Path) -> bool:
    return _normalize_text(text, root) != text or "*" in _normalize_text(text, root)


def _option_candidates(argument: str) -> list[str]:
    _left, separator, right = argument.partition("=")
    if separator and right:
        return [argument, right]
    return [argument]


def _argument_candidates(argument: str) -> list[str]:
    if argument.startswith("-"):
        return _option_candidates(argument)
    if "=" in argument and not argument.startswith("/"):
        return []
    return [argument]


def _argument_path(candidate: str, cwd: Path) -> str | None:
    if not candidate:
        return None
    if "\0" in candidate:
        return None
    path = Path(candidate) if os.path.isabs(candidate) else cwd / candidate
    if not os.path.lexists(path):
        return None
    return str(path)


def _argument_paths(argument: str, cwd: Path) -> list[str]:
    found: list[str] = []
    for candidate in _argument_candidates(argument):
        path = _argument_path(candidate, cwd)
        if path is not None:
            found.append(path)
    return found


def _written_scope(path: Path, path_text: str, root: Path) -> bool:
    return _under_root(path, root) or _is_temporary_path(path_text, root)


def _tree_input(path: Path, root: Path, *, stateful: bool) -> bool:
    if stateful:
        return False
    if not _under_root(path, root):
        return False
    return path.is_dir()


def _written_entry(
    path_text: str, folder: Path, root: Path, *, stateful: bool,
) -> _QuestionFile | None:
    path = Path(path_text)
    if not _written_scope(path, path_text, root):
        return None
    if path.is_file():
        digest = _file_digest(path_text)
        kind = "file"
    elif _tree_input(path, root, stateful=stateful):
        digest = _tree_digest(path)
        kind = "tree"
    else:
        return None
    if digest is None:
        return None
    return _QuestionFile(
        path=_normalize_text(path_text, root), kind=kind, sha256=digest[0], bytes=digest[1],
    )


def _folder_entry(folder: Path, root: Path, *, stateful: bool) -> _QuestionFile | None:
    if stateful or not _under_root(folder, root):
        return None
    folder_text = str(folder)
    digest = _tree_digest(folder)
    return _QuestionFile(
        path=_normalize_text(folder_text, root),
        kind="tree", sha256=digest[0], bytes=digest[1],
    )


def _written_entries(
    argv: Sequence[str], folder: Path, root: Path, *, stateful: bool,
) -> list[_QuestionFile]:
    checked: dict[str, _QuestionFile] = {}
    for argument in argv[1:]:
        for path_text in _argument_paths(argument, folder):
            entry = _written_entry(path_text, folder, root, stateful=stateful)
            if entry is not None:
                checked[path_text] = entry
    folder_entry = _folder_entry(folder, root, stateful=stateful)
    if folder_entry is not None:
        checked[str(folder)] = folder_entry
    return list(dict(sorted(checked.items())).values())


def _question_json(record: _QuestionRecord) -> JsonObject:
    return {
        "program": record["program"],
        "tool": record["tool"],
        "tool_sha256": record["tool_sha256"],
        "arguments": list(record["arguments"]),
        "folder": record["folder"],
        "input": record["input"],
        "input_bytes": record["input_bytes"],
        "files": [
            {
                "path": row["path"], "kind": row["kind"],
                "sha256": row["sha256"], "bytes": row["bytes"],
            }
            for row in record["files"]
        ],
    }


def _resolve_folder(cwd: os.PathLike[str] | str | None) -> Path:
    folder = Path(cwd if cwd is not None else Path.cwd())
    if folder.is_absolute():
        return folder
    return Path(os.path.abspath(folder))


def _normalize_arguments(argv: Sequence[str], root: Path) -> list[str]:
    return [_normalize_text(argument, root) for argument in argv[1:]]


def ask(
    argv: Sequence[str], cwd: os.PathLike[str] | str | None,
    env: Mapping[str, str] | Path | None, stdin: bytes | None,
) -> Question | None:
    """Derive and record the stable question of a command about to start."""
    root = _root.get()
    if root is None or not argv:
        return None
    started = time.monotonic()
    folder = _resolve_folder(cwd)
    program = argv[0]
    tool, tool_digest = _tool_identity(program, str(folder), env)
    input_digest, input_bytes = (None, 0) if stdin is None else (_sha256(stdin), len(stdin))
    record = _QuestionRecord(
        program=_normalize_text(program, root),
        tool=tool,
        tool_sha256=tool_digest,
        arguments=_normalize_arguments(argv, root),
        folder=_normalize_text(str(folder), root),
        input=input_digest,
        input_bytes=input_bytes,
        files=_written_entries(argv, folder, root, stateful=stateful()),
    )
    payload = json.dumps(record, ensure_ascii=True, sort_keys=True, separators=(",", ":"))
    key = _sha256(payload.encode("utf-8"))
    elapsed = time.monotonic() - started
    _append(root, f"{os.getpid()}-questions.jsonl", {"seconds": elapsed})
    return Question(root, key, record)


def record(
    question: Question, check: str | None, started_ns: int, seconds: float,
) -> None:
    """Record one started command and its elapsed seconds under its question."""
    sequence = _sequence.get()
    if sequence is None:
        return
    pid = os.getpid()
    order = sequence.get(pid, 0)
    sequence[pid] = order + 1
    _append(question.root, f"{pid}-commands.jsonl", {
        "pid": pid,
        "order": order,
        "check": check,
        "key": question.key,
        "question": _question_json(question.record),
        "started_ns": started_ns,
        "seconds": seconds,
        "stateful": stateful(),
    })


def _append(root: Path, name: str, row: JsonObject) -> None:
    directory = root / _LEDGER
    try:
        directory.mkdir(parents=True, exist_ok=True)
        descriptor = os.open(
            directory / name,
            os.O_WRONLY | os.O_CREAT | os.O_APPEND,
            0o600,
        )
    except OSError as error:
        raise UsageError(f"{directory}: cannot write the command ledger: {error}") from error
    payload = json.dumps(row, ensure_ascii=True, sort_keys=True, separators=(",", ":")) + "\n"
    try:
        os.write(descriptor, payload.encode("utf-8"))
    finally:
        os.close(descriptor)


@contextlib.contextmanager
def activate(root: Path) -> Iterator[None]:
    """Make ROOT the directory holding the active run's command ledger."""
    token = _root.set(root)
    temporary_token = _temporary.set({str(root): "<run>"})
    sequence_token = _sequence.set({})
    _file_digests.clear()
    try:
        yield
    finally:
        _sequence.reset(sequence_token)
        _temporary.reset(temporary_token)
        _root.reset(token)


def register_temporary(path: Path, prefix: str) -> None:
    """Remember a random temporary name so questions leave its random part out."""
    mappings = _temporary.get()
    root = _root.get()
    if root is None or mappings is None:
        return
    base = f"{prefix.rstrip('-')}-*" if prefix else "<temporary>"
    if path.is_relative_to(root):
        parent = _normalize_text(str(path.parent), root)
        placeholder = f"{parent}/{base}"
    else:
        placeholder = base
    mappings[str(path)] = placeholder


@contextlib.contextmanager
def shared() -> Iterator[None]:
    """Ask identical questions in this block once and share the answer inside the run."""
    token = _sharing.set(True)
    try:
        yield
    finally:
        _sharing.reset(token)


def sharing() -> bool:
    """Report whether the active block shares repeated command answers."""
    return _sharing.get()


@contextlib.contextmanager
def changing_state() -> Iterator[None]:
    """Mark commands started in this block as judging changing state rather than repeating."""
    token = _stateful.set(_stateful.get() + 1)
    try:
        yield
    finally:
        _stateful.reset(token)


def stateful() -> bool:
    """Report whether the current command judges changing state on purpose."""
    return _stateful.get() > 0


def answer_paths(root: Path, key: str) -> tuple[Path, Path]:
    """Locate the shared answer and its lock for one question inside the run."""
    directory = root / _SHARED_ANSWER
    return directory / f"{key}.json", directory / f"{key}.lock"


def _seconds_number(record: Mapping[str, JsonValue], label: str) -> float:
    value = record.get("seconds")
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"{label}: expected a number")
    return float(value)


def _ledger_documents(path: Path) -> list[JsonObject]:
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as error:
        raise UsageError(f"{path}: cannot read the command ledger: {error}") from error
    return [
        mapping(load_json(line), "command ledger row")
        for line in text.split("\n") if line.strip()
    ]


def _ledger_rows(directory: Path, suffix: str) -> list[JsonObject]:
    rows: list[JsonObject] = []
    for path in sorted(directory.glob(f"*-{suffix}.jsonl")):
        rows.extend(_ledger_documents(path))
    return rows


def _ledger_entries(root: Path) -> tuple[float, list[_Entry]]:
    directory = root / _LEDGER
    if not directory.is_dir():
        return 0.0, []
    question_rows = _ledger_rows(directory, "questions")
    command_rows = _ledger_rows(directory, "commands")
    question_seconds = sum(_seconds_number(row, "question seconds") for row in question_rows)
    entries = [_decode_entry(row) for row in command_rows]
    return question_seconds, entries


def _decode_question(document: JsonObject) -> _QuestionRecord:
    expected = set(_QuestionRecord.__annotations__)
    if document.keys() != expected:
        raise ValueError(f"command question: expected fields {', '.join(sorted(expected))}")
    files = [
        _QuestionFile(
            path=field(item.get("path"), str, "question file path"),
            kind=field(item.get("kind"), str, "question file kind"),
            sha256=field(item.get("sha256"), str, "question file sha256"),
            bytes=field(item.get("bytes"), int, "question file bytes"),
        )
        for raw in array(document.get("files"), "question files")
        for item in (mapping(raw, "question file"),)
    ]
    return _QuestionRecord(
        program=field(document.get("program"), str, "question program"),
        tool=optional_field(document.get("tool"), str, "question tool"),
        tool_sha256=optional_field(document.get("tool_sha256"), str, "question tool digest"),
        arguments=[
            field(item, str, "question argument")
            for item in array(document.get("arguments"), "question arguments")
        ],
        folder=field(document.get("folder"), str, "question folder"),
        input=optional_field(document.get("input"), str, "question input"),
        input_bytes=field(document.get("input_bytes"), int, "question input bytes"),
        files=files,
    )


def _decode_entry(decoded: JsonObject) -> _Entry:
    return _Entry(
        key=field(decoded.get("key"), str, "command question key"),
        question=_decode_question(mapping(decoded.get("question"), "command question")),
        check=optional_field(decoded.get("check"), str, "command question check"),
        started_ns=field(decoded.get("started_ns"), int, "command start"),
        order=field(decoded.get("order"), int, "command order"),
        seconds=_seconds_number(decoded, "command seconds"),
        stateful=field(decoded.get("stateful"), bool, "command stateful flag"),
        pid=field(decoded.get("pid"), int, "command process"),
    )


def _repeated_row(rows: list[_Entry]) -> _RepeatedQuestion:
    ordered = sorted(rows, key=lambda row: (row.started_ns, row.pid, row.order))
    question = ordered[0].question
    return _RepeatedQuestion(
        program=question["program"],
        tool=question["tool"],
        tool_sha256=question["tool_sha256"],
        arguments=list(question["arguments"]),
        folder=question["folder"],
        input=question["input"],
        input_bytes=question["input_bytes"],
        files=list(question["files"]),
        count=len(rows),
        seconds=round(sum(row.seconds for row in ordered[1:]), 6),
        checks=sorted({row.check for row in rows if row.check is not None}),
    )


def _grouped_entries(entries: list[_Entry]) -> dict[str, list[_Entry]]:
    grouped: dict[str, list[_Entry]] = defaultdict(list)
    for entry in entries:
        if not entry.stateful:
            grouped[entry.key].append(entry)
    return grouped


def _repeated_rows(grouped: dict[str, list[_Entry]]) -> list[_RepeatedQuestion]:
    return [_repeated_row(rows) for rows in grouped.values() if len(rows) > 1]


def _entry_seconds(entries: list[_Entry]) -> float:
    return sum(entry.seconds for entry in entries)


def _row_seconds(rows: list[_RepeatedQuestion]) -> float:
    return sum(float(row["seconds"]) for row in rows)


def report() -> _CommandReport:
    """Summarize the run's repeated questions, their costs and every command's seconds."""
    root = _root.get()
    if root is None:
        return _CommandReport(
            seconds=0.0, question_seconds=0.0, repeated_seconds=0.0, repeated=[], other_seconds=0.0,
        )
    question_seconds, entries = _ledger_entries(root)
    repeated = _repeated_rows(_grouped_entries(entries))
    repeated.sort(key=lambda row: (-row["seconds"], row["program"], row["arguments"], row["folder"]))
    top = repeated[:_REPEATED_LIMIT]
    other_seconds = _row_seconds(repeated[_REPEATED_LIMIT:])
    repeated_seconds = _row_seconds(repeated)
    return _CommandReport(
        seconds=round(float(_entry_seconds(entries)), 6),
        question_seconds=round(float(question_seconds), 6),
        repeated_seconds=round(float(repeated_seconds), 6),
        repeated=top,
        other_seconds=round(float(other_seconds), 6),
    )
