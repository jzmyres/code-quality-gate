"""Function records and publication for pytest test maps."""
from __future__ import annotations

import json
import os
from collections.abc import Iterable
from pathlib import Path, PurePosixPath

from .files import changed_paths, git, split_nul
from .json_input import JsonValue, array, field, load_json, mapping
from .policy import UsageError
from .runner import publication_directory

type TestFunctions = dict[str, dict[str, list[str]]]


def merge_test_functions(parts: Iterable[TestFunctions]) -> TestFunctions:
    """Combine process-local records and require exactly one owner of each node ID."""
    tests: TestFunctions = {}
    for part in parts:
        for node, functions in part.items():
            if node in tests:
                raise ValueError(f"expected one part per test ID, got duplicate test ID {node!r}")
            tests[node] = functions
    return tests


def _relative_path(path: str) -> bool:
    relative = PurePosixPath(path)
    return (bool(relative.parts) and not relative.is_absolute() and ".." not in relative.parts
            and relative.as_posix() == path and "\0" not in path)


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


def load_test_function_parts(path: Path) -> TestFunctions:
    """Validate and merge the process-local parts of one pytest run."""
    parts = array(load_json(path.read_text(encoding="utf-8")), "pytest function map parts")
    return merge_test_functions(_validate_test_functions(part) for part in parts)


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


def write_test_map(path: Path, *, commit: str, policy_sha256: str, tests: TestFunctions) -> None:
    """Publish the stamped artifact atomically."""
    try:
        with publication_directory(prefix=".qg-test-map-", dir=path.parent) as directory:
            temporary = Path(directory) / "test-map.json"
            document = {"commit": commit, "policy_sha256": policy_sha256, "tests": tests}
            temporary.write_text(json.dumps(document, indent=2, sort_keys=True) + "\n", encoding="utf-8")
            os.replace(temporary, path)
    except OSError as error:
        raise UsageError(f"--test-map {path}: cannot write map: {error}") from error
