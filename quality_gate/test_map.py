"""Function and runtime-input records and publication for pytest test maps."""
from __future__ import annotations

import hashlib
import json
import os
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path, PurePosixPath

from .files import changed_paths, git, split_nul
from .json_input import JsonValue, array, field, load_json, mapping
from .policy import UsageError
from .runner import publication_directory

type TestFunctions = dict[str, dict[str, list[str]]]
type InputDigests = dict[str, str | None]
type TestInputs = dict[str, InputDigests | None]

_SHA256_HEX_LENGTH = hashlib.sha256().digest_size * 2
_HEX_DIGITS = frozenset("0123456789abcdef")


@dataclass(frozen=True)
class TestMap:
    """Per-test recorded functions and optional per-test and suite-level runtime input digests."""

    tests: TestFunctions
    inputs: TestInputs | None = None
    suite_inputs: InputDigests | None = None


def hash_file_or_missing(path: Path) -> str | None:
    """Return the SHA-256 hex digest of a regular file, or None if missing or unreadable."""
    try:
        if not path.is_file():
            return None
        return hashlib.sha256(path.read_bytes()).hexdigest()
    except OSError:
        return None


def merge_test_functions(parts: Iterable[TestFunctions]) -> TestFunctions:
    """Combine process-local records and require exactly one owner of each node ID."""
    tests: TestFunctions = {}
    for part in parts:
        for node, functions in part.items():
            if node in tests:
                raise ValueError(f"expected one part per test ID, got duplicate test ID {node!r}")
            tests[node] = functions
    return tests


def merge_test_inputs(parts: Iterable[TestInputs]) -> TestInputs:
    """Combine process-local input records and require exactly one owner of each node ID."""
    inputs: TestInputs = {}
    for part in parts:
        for node, files in part.items():
            if node in inputs:
                raise ValueError(f"expected one part per test ID, got duplicate test ID {node!r}")
            inputs[node] = files
    return inputs


def merge_suite_inputs(parts: Iterable[InputDigests | None]) -> InputDigests | None:
    """Combine process-local suite-level input records; any incomplete part marks the suite incomplete."""
    merged: InputDigests = {}
    for part in parts:
        if part is None:
            return None
        for path, digest in part.items():
            if path not in merged:
                merged[path] = digest
            elif merged[path] != digest:
                merged[path] = None
    return merged


def _relative_path(path: str) -> bool:
    relative = PurePosixPath(path)
    return (bool(relative.parts) and not relative.is_absolute() and ".." not in relative.parts
            and relative.as_posix() == path and "\0" not in path)


def _sha256_hex(digest: str) -> bool:
    return len(digest) == _SHA256_HEX_LENGTH and all(char in _HEX_DIGITS for char in digest)


def _validate_test_functions(value: JsonValue) -> TestFunctions:
    """Validate the producer's node, file and function records without projecting them."""
    tests: TestFunctions = {}
    for node, sources in mapping(value, "tests").items():
        if not node or "\0" in node:
            raise ValueError(f"tests: expected a pytest node ID, got {node!r}")
        files: dict[str, list[str]] = {}
        for source, raw_names in mapping(sources, f"tests[{node!r}]").items():
            if not _relative_path(source):
                raise ValueError(f"tests[{node!r}]: expected a repository-relative path, got {source!r}")
            label = f"tests[{node!r}][{source!r}]"
            names = [field(name, str, label) for name in array(raw_names, label)]
            if not names or any(not name or "\0" in name for name in names) or len(set(names)) != len(names):
                raise ValueError(f"{label}: expected distinct nonempty qualified names, got {names!r}")
            files[source] = names
        tests[node] = files
    return tests


def _validate_input_digests(value: JsonValue, label: str) -> InputDigests:
    """Validate repository-relative paths mapped to lowercase SHA-256 hex digests or null."""
    files: InputDigests = {}
    for source, raw_digest in mapping(value, label).items():
        if not _relative_path(source):
            raise ValueError(f"{label}: expected a repository-relative path, got {source!r}")
        if raw_digest is None:
            files[source] = None
        elif isinstance(raw_digest, str) and _sha256_hex(raw_digest):
            files[source] = raw_digest
        else:
            raise ValueError(
                f"{label}[{source!r}]: expected a lowercase SHA-256 hex digest or null, "
                f"got {raw_digest!r}"
            )
    return files


def _validate_test_inputs(value: JsonValue) -> TestInputs:
    """Validate each test node's repository-relative runtime inputs and SHA-256 digests."""
    inputs: TestInputs = {}
    for node, raw_files in mapping(value, "inputs").items():
        if not node or "\0" in node:
            raise ValueError(f"inputs: expected a pytest node ID, got {node!r}")
        inputs[node] = None if raw_files is None else _validate_input_digests(raw_files, f"inputs[{node!r}]")
    return inputs


def _validate_suite_inputs(value: JsonValue) -> InputDigests | None:
    """Validate suite-level runtime inputs or null when suite-level inputs are not fully recorded."""
    if value is None:
        return None
    return _validate_input_digests(value, "suite_inputs")


def load_test_map_parts(path: Path) -> TestMap:
    """Validate and merge the process-local function and input parts of one pytest run."""
    raw_parts = array(load_json(path.read_text(encoding="utf-8")), "pytest function map parts")
    function_parts: list[TestFunctions] = []
    input_parts: list[TestInputs] = []
    suite_input_parts: list[InputDigests | None] = []
    required = {"tests", "inputs", "suite_inputs"}
    for index, raw_part in enumerate(raw_parts):
        part = mapping(raw_part, f"pytest function map parts[{index}]")
        if part.keys() != required:
            raise ValueError(
                f"pytest function map parts[{index}]: expected fields {sorted(required)!r}, "
                f"got {sorted(part)!r}"
            )
        function_parts.append(_validate_test_functions(part["tests"]))
        input_parts.append(_validate_test_inputs(part["inputs"]))
        suite_input_parts.append(_validate_suite_inputs(part["suite_inputs"]))
    return TestMap(
        tests=merge_test_functions(function_parts),
        inputs=merge_test_inputs(input_parts),
        suite_inputs=merge_suite_inputs(suite_input_parts),
    )


def map_revision(root: Path, path: Path) -> str:
    """Require the worktree tested for a map to match an identifiable commit."""
    label = f"--test-map {path}"
    commit = git(root, ["rev-parse", "--verify", "HEAD"], label).decode("ascii").strip()
    changed = changed_paths(root, commit, label)
    changed.update(split_nul(git(root, ["ls-files", "--others", "--exclude-standard", "-z"], label)))
    if changed:
        names = ", ".join(sorted(changed))
        raise UsageError(f"{label}: expected a clean worktree at {commit}, got changes to {names}")
    return commit


def write_test_map(
    path: Path,
    *,
    commit: str,
    policy_sha256: str,
    tests: TestFunctions,
    inputs: TestInputs,
    suite_inputs: InputDigests | None,
) -> None:
    """Publish the stamped artifact atomically."""
    try:
        with publication_directory(prefix=".qg-test-map-", dir=path.parent) as directory:
            temporary = Path(directory) / "test-map.json"
            document = {
                "commit": commit,
                "policy_sha256": policy_sha256,
                "tests": tests,
                "inputs": inputs,
                "suite_inputs": suite_inputs,
            }
            temporary.write_text(json.dumps(document, indent=2, sort_keys=True) + "\n", encoding="utf-8")
            os.replace(temporary, path)
    except OSError as error:
        raise UsageError(f"--test-map {path}: cannot write map: {error}") from error


def read_test_map(path: Path, *, commit: str, policy_sha256: str | None) -> TestMap:
    """Read the writer's function and runtime-input records for the judged base and loaded policy."""
    try:
        document = mapping(load_json(path.read_text(encoding="utf-8")), "test map")
        for key, expected in (("commit", commit), ("policy_sha256", policy_sha256)):
            actual = document.get(key)
            if expected is None or actual != expected:
                raise ValueError(f"{key}: expected {expected!r}, got {actual!r}")
        base_fields = {"commit", "policy_sha256", "tests"}
        full_fields = base_fields | {"inputs", "suite_inputs"}
        if document.keys() not in (base_fields, full_fields):
            raise ValueError(f"expected fields {sorted(full_fields)!r}, got {sorted(document)!r}")
        tests = _validate_test_functions(document["tests"])
        if "inputs" not in document:
            return TestMap(tests=tests, inputs=None, suite_inputs=None)
        inputs = _validate_test_inputs(document["inputs"])
        suite_inputs = _validate_suite_inputs(document["suite_inputs"])
        return TestMap(tests=tests, inputs=inputs, suite_inputs=suite_inputs)
    except (OSError, ValueError, RecursionError) as error:
        raise UsageError(f"--test-map {path}: {error}") from error
