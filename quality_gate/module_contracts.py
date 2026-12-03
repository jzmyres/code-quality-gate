"""Check changes to protected module entry points."""
from __future__ import annotations

from collections.abc import Iterable
from pathlib import Path
from typing import TypedDict

from .files import DiffBase, DiffBaseOverride, changed_paths, git, split_nul, untracked_files
from .policy import Config, GateError, UsageError
from .ratchet import SHARED_ENTRY_POINT


class SharedEntryPointFinding(TypedDict):
    """Record an owned feature changed alongside a protected path."""

    rule: str
    file: str
    module: str
    protected_path: str
    message: str


def _tree_entry_modes(root: Path, commit: str, paths: Iterable[str]) -> dict[str, str]:
    raw = git(
        root, ["--literal-pathspecs", "ls-tree", "-t", "-z", "--full-tree", commit, "--", *paths],
        "base tree inspection",
    )
    entries = {}
    for record in split_nul(raw):
        metadata, _, path = record.partition("\t")
        entries[path] = metadata.split()[0]
    return entries


def _validate_protected_tree(root: Path, config: Config, base: DiffBase) -> None:
    declarations = {
        path: f"modules.{name}.protected_paths[{index}]"
        for name, module in config.modules.items()
        for index, path in enumerate(module.protected_paths)
    }
    if not declarations:
        return
    modes = _tree_entry_modes(root, base.commit, declarations)
    entry_kinds = {None: "no entry for", "040000": "directory", "120000": "symlink", "160000": "gitlink"}
    for path, item in declarations.items():
        mode = modes.get(path)
        if mode not in ("100644", "100755"):
            kind = entry_kinds[mode]
            raise UsageError(
                f"{config.path}: {item}: expected a regular file in diff base {base.commit}, "
                f"got {kind} {path!r}"
            )


def shared_changed_paths(
    root: Path, config: Config, diff: DiffBaseOverride,
) -> tuple[set[str] | frozenset[str], str | None]:
    """Find changes to protected and owned paths from the selected revision."""
    shared_base = config.shared_base
    if shared_base is None:
        return frozenset(), None
    try:
        base = diff.for_scope(root, shared_base)
        _validate_protected_tree(root, config, base)
        paths = changed_paths(root, base.commit, "changed-file selection")
        paths.update(untracked_files(root))
        return paths, base.commit
    except UsageError:
        raise
    except GateError as error:
        raise UsageError(f"module-graph: {error}") from error


def shared_entry_point_findings(
    config: Config, owners: dict[str, str], changed: set[str] | frozenset[str],
) -> list[SharedEntryPointFinding]:
    """Report when the same change touches an owned file and a protected path."""
    protected = {path for module in config.modules.values() for path in module.protected_paths}
    edited_protected = sorted(protected.intersection(changed))
    features = sorted((changed - protected).intersection(owners))
    return [
        SharedEntryPointFinding(
            rule=SHARED_ENTRY_POINT, file=feature, module=owners[feature], protected_path=path,
            message=f"{feature} changes with protected path {path}. Put the registration or "
                    f"documentation beside {feature} in module {owners[feature]}.",
        )
        for feature in features for path in edited_protected
    ]
