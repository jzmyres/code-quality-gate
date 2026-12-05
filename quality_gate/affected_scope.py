"""Compute the affected scope for a preflight run from measured imports and test ownership."""
from __future__ import annotations

import ast
import io
import os
import posixpath
import tokenize
from collections import deque
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, replace
from fnmatch import fnmatchcase
from pathlib import Path, PurePosixPath
from typing import Never

from . import languages, module_graph, python_lang, ratchet
from .adapter_core import adapter_for
from .files import SOURCE_LANGUAGE_BY_SUFFIX, read_regular, source_languages
from .gate_result import Baselines, load_check_baseline
from .graph_evidence import AffectedScope as AffectedScope
from .graph_evidence import AlwaysAffectedImport, DependencyEvidence, Edge, Extraction, GraphCache
from .policy import RATCHET_BUDGET_SECONDS, Config, GateError
from .test_map import InputDigests, TestInputs, TestMap, hash_file_or_missing

class _PreflightRefusalError(GateError):
    """Raised when the planner cannot soundly determine the affected scope."""

    exit_code = 2


@dataclass(frozen=True, kw_only=True)
class PlanInputs:
    """Supply inventory, policy, graph readers and baseline entries to the planner."""

    root: Path
    config: Config
    inventory_files: list[str]
    classes: dict[str, str]
    drivers: Mapping[str, languages.Language]
    graph_cache: GraphCache | None = None
    protected_changes: Callable[[Config, Iterable[str]], list[str]] | None = None
    test_map: TestMap | None = None
    collect_tests: Callable[[], tuple[dict[str, str], str | None]] | None = None
    suite_plugins: tuple[str, ...] = ()
    baselines: Baselines | None = None


def _is_code_path(path: str, config: Config, classes: Mapping[str, str]) -> bool:
    if path in classes:
        return config.classes[classes[path]].code
    matched = [rule for rule in config.rules if fnmatchcase(path, rule.pattern)]
    if matched:
        return any(config.classes[rule.class_name].code for rule in matched)
    return Path(path).suffix.lower() in SOURCE_LANGUAGE_BY_SUFFIX


def _source_kinds(inputs: PlanInputs) -> dict[str, str | None]:
    code_files = [
        path for path in inputs.inventory_files
        if path in inputs.classes and inputs.config.classes[inputs.classes[path]].code
    ]
    if inputs.graph_cache is not None:
        blocked = inputs.graph_cache.classification_errors.keys() & code_files
        if blocked:
            path = min(blocked)
            _refuse(path, inputs.graph_cache.classification_errors[path])
    return source_languages(inputs.root, code_files, inputs.config, inputs.classes)


def _has_changed_code(
    inputs: PlanInputs, changed: tuple[str, ...], source_kinds: Mapping[str, str | None],
) -> bool:
    has_code = False
    for path in changed:
        if not _is_code_path(path, inputs.config, inputs.classes):
            continue
        has_code = True
        language = source_kinds.get(path, SOURCE_LANGUAGE_BY_SUFFIX.get(Path(path).suffix.lower()))
        driver = inputs.drivers.get(language) if language is not None else None
        if driver is None or driver.module_edges is None:
            _refuse(path, f"language {language or 'unknown'} has no dependency graph reader")
    return has_code


def _refuse(path: str, cause: str | Exception) -> Never:
    raise _PreflightRefusalError(f"preflight refused: {path}: {cause}; run the full gate")


def _transitive_importers(changed: set[str], edges: list[Edge]) -> set[str]:
    incoming: dict[str, set[str]] = {}
    for edge in edges:
        incoming.setdefault(edge.target, set()).add(edge.source)
    seen = set(changed)
    queue = deque(sorted(changed))
    while queue:
        current = queue.popleft()
        for source in sorted(incoming.get(current, ())):
            if source not in seen:
                seen.add(source)
                queue.append(source)
    return seen - changed


def _read_python(root: Path, path: str) -> str:
    try:
        raw = read_regular(root, path)
        if raw is None:
            candidate = root / path
            if candidate.is_symlink():
                resolved = candidate.resolve()
                resolved_root = root.resolve()
                if resolved.is_relative_to(resolved_root):
                    raw = read_regular(root, resolved.relative_to(resolved_root).as_posix())
        if raw is None:
            _refuse(path, "expected a readable regular file")
        encoding, _ = tokenize.detect_encoding(io.BytesIO(raw).readline)
        return raw.decode(encoding)
    except (SyntaxError, UnicodeError, OSError) as error:
        _refuse(path, error)
    except GateError as error:
        if isinstance(error, _PreflightRefusalError):
            raise
        _refuse(path, error)


def _parse_python(root: Path, path: str) -> ast.Module:
    source = _read_python(root, path)
    try:
        return ast.parse(source, filename=path)
    except (SyntaxError, ValueError, RecursionError) as error:
        _refuse(path, error)


def _python_imported_names(root: Path, source: str, imports: module_graph.PythonImports) -> set[str]:
    tree = _parse_python(root, source)
    identities = imports.identities([source]).get(source, frozenset())
    package_parts: tuple[str, ...] = ()
    if identities:
        primary = sorted(identities)[0]
        parts = tuple(primary.split("."))
        package_parts = parts if PurePosixPath(source).name == "__init__.py" else parts[:-1]
    found: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            found.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            base = node.module or ""
            if node.level:
                if node.level > len(package_parts):
                    continue
                parent = package_parts[: len(package_parts) - node.level + 1]
                base = ".".join((*parent, base)).rstrip(".")
            if base:
                found.add(base)
            found.update(
                f"{base}.{alias.name}" if base else alias.name
                for alias in node.names if alias.name != "*"
            )
    return found


def _python_defined_names(root: Path, paths: Iterable[str]) -> set[str]:
    defined: set[str] = set()
    for path in paths:
        tree = _parse_python(root, path)
        for node in tree.body:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                defined.add(node.name)
    return defined


def _python_test_mentions(root: Path, test_path: str) -> tuple[set[str], set[str]]:
    source = _read_python(root, test_path)
    try:
        return python_lang.test_references(test_path, source)
    except GateError as error:
        _refuse(test_path, error)


def _reference_owning_tests(
    inputs: PlanInputs, python_files: set[str], targets: set[str], test_files: frozenset[str],
) -> set[str]:
    target_python = sorted(targets & python_files)
    if not target_python:
        return set()
    imports = module_graph.PythonImports.from_repository(inputs.root, inputs.config.python_import_roots)
    identities = imports.identities(python_files)
    target_modules: set[str] = set()
    for path in target_python:
        target_modules.update(identities.get(path, ()))
    target_defs = _python_defined_names(inputs.root, target_python)
    extra: set[str] = set()
    for test_path in sorted(python_files & test_files):
        names, modules = _python_test_mentions(inputs.root, test_path)
        if not target_modules.isdisjoint(modules) or (target_defs and not target_defs.isdisjoint(names)):
            extra.add(test_path)
    return extra


def _always_affected(extraction: Extraction) -> tuple[AlwaysAffectedImport, ...]:
    evidence = extraction.evidence
    diagnostics = [*evidence.unresolved, *evidence.reader_refusals]
    affected: list[AlwaysAffectedImport] = []
    for row in sorted(diagnostics, key=lambda item: (item["file"], item["line"])):
        if row["kind"] == "reader-error":
            _refuse(f"{row['file']}:{row['line']}", row["message"])
        reason = row.get("reason")
        affected.append(AlwaysAffectedImport(
            file=row["file"], line=row["line"],
            reason=reason if isinstance(reason, str) else row["message"],
        ))
    return tuple(affected)


def _symlink_edges(root: Path, inventory_files: Iterable[str]) -> list[Edge]:
    resolved_root = root.resolve()
    edges: list[Edge] = []
    for path in sorted(set(inventory_files)):
        candidate = root / path
        if not candidate.is_symlink():
            continue
        targets: set[str] = set()
        current = candidate
        seen_paths: set[Path] = set()
        while current.is_symlink() and current not in seen_paths:
            seen_paths.add(current)
            try:
                link_target = Path(os.readlink(current))
            except OSError:
                break
            next_path = link_target if link_target.is_absolute() else current.parent / link_target
            try:
                resolved = next_path.resolve()
            except OSError:
                break
            if resolved.is_relative_to(resolved_root):
                rel = resolved.relative_to(resolved_root).as_posix()
                if rel != path:
                    targets.add(rel)
            current = next_path
        for target in sorted(targets):
            edges.append(Edge(path, target, 1, "symlink"))
    return edges


def _normalized_deleted_target(source: str, operand: str, deleted_set: set[str]) -> str | None:
    parent = PurePosixPath(source).parent.as_posix()
    candidates = [
        posixpath.normpath(posixpath.join(parent, operand)),
        posixpath.normpath(operand),
    ]
    for candidate in candidates:
        if candidate in deleted_set:
            return candidate
    return None


def _refuse_deleted_importers(
    inputs: PlanInputs, python_files: set[str], deleted: list[str], extraction: Extraction,
) -> None:
    if not deleted:
        return
    deleted_python = [path for path in deleted if path.endswith(".py")]
    if deleted_python:
        imports = module_graph.PythonImports.from_repository(
            inputs.root, inputs.config.python_import_roots,
        )
        try:
            live_identities = imports.identities(python_files)
        except ValueError as error:
            _refuse("python_import_roots", error)
        live_modules = {name for names in live_identities.values() for name in names}
        module_to_deleted: dict[str, str] = {}
        for deleted_path in sorted(deleted_python):
            deleted_names = imports.identities([deleted_path]).get(deleted_path, frozenset())
            for module_name in sorted(deleted_names):
                if module_name not in live_modules:
                    module_to_deleted.setdefault(module_name, deleted_path)
        if module_to_deleted:
            for source in sorted(python_files):
                imported = _python_imported_names(inputs.root, source, imports)
                for name in sorted(imported & module_to_deleted.keys()):
                    deleted_path = module_to_deleted[name]
                    raise _PreflightRefusalError(
                        f"preflight refused: {deleted_path}: deleted or renamed module is still "
                        f"imported by {source}; run the full gate"
                    )
    deleted_set = set(deleted)
    for item in extraction.evidence.unresolved:
        operand = item.get("operand")
        if not isinstance(operand, str) or not operand:
            continue
        matched = _normalized_deleted_target(item["file"], operand, deleted_set)
        if matched is not None:
            raise _PreflightRefusalError(
                f"preflight refused: {matched}: deleted or renamed module is still "
                f"referenced by {item['file']}:{item['line']}; run the full gate"
            )


def plan_preflight(inputs: PlanInputs, changed_paths: Iterable[str]) -> AffectedScope:
    """Compute changed files, transitive dependents and owning tests once for a preflight run."""
    changed = tuple(sorted(set(changed_paths)))
    protected_changes = inputs.protected_changes
    triggers = protected_changes(inputs.config, changed) if protected_changes is not None else []
    map_used = inputs.test_map is not None
    if triggers:
        return AffectedScope(
            changed=changed,
            dependent=(),
            owning_tests=(),
            always_affected=(),
            graph_evaluated=False,
            widened=True,
            widened_reason=f"whole-tree change: {', '.join(triggers)}",
            map_used=map_used,
        )
    inventory_set = frozenset(inputs.inventory_files)
    changed_set = set(changed)
    symlink_edges = _symlink_edges(inputs.root, inputs.inventory_files)
    try:
        source_kinds = _source_kinds(inputs)
        changed_code = _has_changed_code(inputs, changed, source_kinds) or any(
            edge.target in changed_set and _is_code_path(edge.source, inputs.config, inputs.classes)
            for edge in symlink_edges
        )
        sources = {
            path: language for path, language in source_kinds.items()
            if language is not None and language in inputs.drivers
            and inputs.drivers[language].module_edges is not None
        }
        extraction = module_graph.extract_edges(
            inputs.root,
            sources,
            python_import_roots=inputs.config.python_import_roots,
            execution=module_graph.GraphExecution(
                partial=DependencyEvidence(python_import_roots=inputs.config.python_import_roots),
                budget=RATCHET_BUDGET_SECONDS,
                driver_for=module_graph.edge_driver(inputs.drivers),
            ),
            graph_cache=inputs.graph_cache,
        )
    except _PreflightRefusalError:
        raise
    except (GateError, ValueError, OSError, SyntaxError, RecursionError) as error:
        raise _PreflightRefusalError(
            f"preflight refused: dependency graph extraction failed: {error}; run the full gate"
        ) from error
    always_affected = _always_affected(extraction)
    unknown = {item["file"] for item in always_affected}
    importers = unknown - changed_set
    python_files = {path for path, language in sources.items() if language == languages.PYTHON}
    all_edges = [*extraction.edges, *symlink_edges]
    if changed_code:
        _refuse_deleted_importers(inputs, python_files, sorted(changed_set - inventory_set), extraction)
        importers.update(_transitive_importers(changed_set | unknown, all_edges) - changed_set)
    suite_reason = _suite_ownership_gap(changed, source_kinds)
    recorded_inputs = inputs.test_map.inputs if inputs.test_map is not None else None
    if suite_reason is None and inputs.test_map is not None and recorded_inputs is not None:
        suite_reason = _suite_input_gap(inputs.root, inputs.test_map.suite_inputs)
    discovered_tests: dict[str, str] = {}
    if suite_reason is None and inputs.collect_tests is not None and (
        changed_code or unknown or inputs.test_map is not None
    ):
        discovered_tests, suite_reason = inputs.collect_tests()
    test_files = frozenset(discovered_tests.values())
    if suite_reason is None and changed_code:
        suite_reason = _unindexed_python_gap(inputs, changed_set - test_files, python_files)
    if suite_reason is None and changed_code:
        suite_reason = _implicit_runner_gap(inputs, (changed_set | importers) & python_files, python_files)
    dependent = importers - test_files
    owning = (importers | changed_set) & test_files
    if changed_code:
        owning.update(_reference_owning_tests(
            inputs, python_files, changed_set | dependent, test_files - owning,
        ))
    affected = changed_set | dependent | unknown
    mapped_set = {
        node for node, files in (inputs.test_map.tests if inputs.test_map is not None else {}).items()
        if files.keys() & affected
    }
    if recorded_inputs is not None:
        mapped_set.update(_changed_input_nodes(inputs.root, recorded_inputs))
    mapped = tuple(sorted(mapped_set))
    suite_not_covered_reason: str | None = None
    if suite_reason is None:
        if recorded_inputs is None:
            suite_not_covered_reason = "per-test inputs not recorded"
        else:
            affected_file_set = affected | owning
            if any(
                node not in recorded_inputs
                for node, path in discovered_tests.items()
                if path not in affected_file_set and node not in mapped_set
            ):
                suite_not_covered_reason = "per-test inputs not recorded"
    scope = AffectedScope(
        changed=changed,
        dependent=tuple(sorted(dependent)),
        owning_tests=tuple(sorted(owning)),
        always_affected=always_affected,
        mapped_tests=mapped,
        map_used=map_used,
        suite_widened_reason=suite_reason,
        suite_not_covered_reason=suite_not_covered_reason,
    )
    return _widen_if_needed(inputs, scope)


def _widen_if_needed(inputs: PlanInputs, scope: AffectedScope) -> AffectedScope:
    paths = frozenset(scope.affected_files())
    day = ratchet.RUN_DATE.get()
    for check_id, check in inputs.config.checks.items():
        if check.baseline is None:
            continue
        descriptor = adapter_for(check.adapter)
        assert descriptor is not None
        if descriptor.preflight != "scoped":
            continue
        if inputs.baselines is not None and check_id in inputs.baselines:
            entries = inputs.baselines[check_id]
        else:
            try:
                entries = load_check_baseline(check)
            except GateError:
                reason = f"{check_id}: baseline unavailable for expiry check"
                return replace(scope, widened=True, widened_reason=reason, suite_not_covered_reason=None)
        assert day is not None
        expired = [entry for entry in entries if ratchet.baseline_expired(entry, day)]
        if ratchet.baseline_scope(inputs.root, check.adapter, expired, set(paths), affected=paths).unselected:
            reason = f"{check_id}: expired baseline outside affected files"
            return replace(scope, widened=True, widened_reason=reason, suite_not_covered_reason=None)
    if not scope.changed:
        reason = "empty diff: runtime inputs can change outside Git"
        return replace(scope, widened=True, widened_reason=reason, suite_not_covered_reason=None)
    return scope


def _suite_input_gap(root: Path, suite_inputs: InputDigests | None) -> str | None:
    if suite_inputs is None:
        return "suite-level inputs not fully recorded"
    changed = [
        rel_path for rel_path, expected in sorted(suite_inputs.items())
        if expected is None or hash_file_or_missing(root / rel_path) != expected
    ]
    return f"changed or missing suite-level inputs: {', '.join(changed)}" if changed else None


def _changed_input_nodes(root: Path, recorded_inputs: TestInputs) -> set[str]:
    selected: set[str] = set()
    digests: dict[str, str | None] = {}
    for node, file_digests in recorded_inputs.items():
        if file_digests is None:
            selected.add(node)
            continue
        for rel_path, expected in file_digests.items():
            if expected is None:
                selected.add(node)
                break
            if rel_path not in digests:
                digests[rel_path] = hash_file_or_missing(root / rel_path)
            if digests[rel_path] != expected:
                selected.add(node)
                break
    return selected


def _implicit_runner_gap(
    inputs: PlanInputs, affected_python: set[str], python_files: set[str],
) -> str | None:
    if inputs.suite_plugins and affected_python:
        imports = module_graph.PythonImports.from_repository(
            inputs.root, inputs.config.python_import_roots,
        )
        identities = imports.identities(python_files)
        plugin_set = set(inputs.suite_plugins)
        matched = sorted(
            path for path in affected_python
            if identities.get(path, frozenset()) & plugin_set
        )
        if matched:
            return f"changed implicit pytest plugin: {', '.join(matched)}"
    load_tests_hooks: list[str] = []
    for path in sorted(affected_python):
        tree = _parse_python(inputs.root, path)
        if any(isinstance(node, ast.FunctionDef) and node.name == "load_tests" for node in tree.body):
            load_tests_hooks.append(path)
    if load_tests_hooks:
        return f"changed unittest load_tests hook: {', '.join(load_tests_hooks)}"
    return None


def _suite_ownership_gap(changed: tuple[str, ...], kinds: Mapping[str, str | None]) -> str | None:
    unknown = [
        path for path in changed
        if kinds.get(path) != languages.PYTHON
        or PurePosixPath(path).name in {"conftest.py", "__init__.py"}
    ]
    return f"static ownership cannot place: {', '.join(unknown)}" if unknown else None


def _unindexed_python_gap(
    inputs: PlanInputs, changed_non_tests: set[str], python_files: set[str],
) -> str | None:
    targets = sorted(changed_non_tests & python_files)
    if not targets:
        return None
    imports = module_graph.PythonImports.from_repository(inputs.root, inputs.config.python_import_roots)
    identities = imports.identities(python_files)
    unindexed = [path for path in targets if not identities.get(path)]
    return f"static ownership cannot place: {', '.join(unindexed)}" if unindexed else None
