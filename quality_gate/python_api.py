"""Resolve Python interface references and exception ancestry without importing source."""
from __future__ import annotations

import ast
import builtins
from collections.abc import Iterator
from dataclasses import dataclass
from importlib.util import resolve_name
from pathlib import Path
from typing import TypeGuard

from .api_contract import ApiFinding, ApiSources
from .api_shape import placeholder_docstring
from .files import Repository
from .graph_evidence import SourceReadError
from .module_graph import PythonImports
from .policy import GateError
from .python_syntax import declared_exports, is_private_name, read_python, top_level_statements

type _Definition = ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef
type _Target = tuple[str, tuple[str, ...]]
type _Binding = tuple[str, tuple[str, ...], int]
type _Reference = tuple[tuple[str, ...], int]
_DEFINITIONS = (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)


def _parts(node: ast.AST) -> tuple[str, ...]:
    match node:
        case ast.Name(id=name):
            return (name,)
        case ast.Attribute(value=value, attr=name) if (prefix := _parts(value)):
            return (*prefix, name)
        case _:
            return ()


def _from_base(node: ast.ImportFrom, package: str) -> tuple[str, ...] | None:
    name = "." * node.level + (node.module or "")
    try:
        return tuple(resolve_name(name, package).split("."))
    except ImportError:
        return None


def _from_bindings(node: ast.ImportFrom, package: str) -> Iterator[_Binding]:
    base = _from_base(node, package)
    if base is None:
        return
    for alias in node.names:
        yield alias.asname or alias.name, (*base, alias.name), node.lineno


def _imports(tree: ast.Module, package: str) -> Iterator[_Binding]:
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                parts = tuple(alias.name.split("."))
                if alias.asname:
                    yield alias.asname, parts, node.lineno
                else:
                    yield parts[0], parts[:1], node.lineno
        elif isinstance(node, ast.ImportFrom):
            yield from _from_bindings(node, package)


@dataclass(frozen=True, kw_only=True)
class Declarations:
    """Name the module syntax that declares an interface for callers outside the repository."""

    export_list: str
    main_module: str


def _main_guard(node: ast.stmt, main_module: str) -> TypeGuard[ast.If]:
    if not isinstance(node, ast.If):
        return False
    match node.test:
        case ast.Compare(left=ast.Name(id="__name__"), ops=[ast.Eq()],
                         comparators=[ast.Constant(value=value)]):
            return value == main_module
        case ast.Compare(left=ast.Constant(value=value), ops=[ast.Eq()],
                         comparators=[ast.Name(id="__name__")]):
            return value == main_module
        case _:
            return False


@dataclass(frozen=True)
class _Module:
    path: str
    tree: ast.Module
    imports: dict[str, tuple[str, ...]]
    references: tuple[_Reference, ...]


def _attribute_references(tree: ast.Module, imports: dict[str, tuple[str, ...]]) -> Iterator[_Reference]:
    for node in ast.walk(tree):
        if not isinstance(node, ast.Attribute):
            continue
        parts = _parts(node)
        if parts and (prefix := imports.get(parts[0])):
            yield (*prefix, *parts[1:]), node.lineno


def _module(sources: ApiSources, paths: PythonImports, path: str) -> _Module:
    try:
        content = Repository(sources.root).read(path)
    except GateError as error:
        reason = str(error).removeprefix(f"cannot scan {path}: ")
        raise SourceReadError(f"{path}: {reason}", stage="preparation") from error
    if content is None:
        raise SourceReadError(
            f"{path}: expected a readable Python source file", stage="preparation",
        )
    tree = read_python(path, content).tree
    package = ".".join(paths.package(Path(path)))
    bindings = tuple(_imports(tree, package))
    imports = {name: target for name, target, _ in bindings}
    refs = ((target, line) for _, target, line in bindings)
    return _Module(path, tree, imports, (*refs, *_attribute_references(tree, imports)))


def _target(providers: dict[str, str], parts: tuple[str, ...]) -> _Target | None:
    for end in range(len(parts), 0, -1):
        module = providers.get(".".join(parts[:end]))
        if module is not None:
            return module, parts[end:]
    return None


def _referenced_interfaces(module: _Module, providers: dict[str, str]) -> Iterator[tuple[_Target, int]]:
    for reference, line in module.references:
        target = _target(providers, reference)
        if target is not None and target[0] != module.path and target[1]:
            yield target, line


def _private_references(
    module: _Module, providers: dict[str, str], consumed: set[_Target],
) -> Iterator[ApiFinding]:
    for (path, names), line in _referenced_interfaces(module, providers):
        consumed.add((path, names[:1]))
        for private in names:
            if is_private_name(private):
                yield ApiFinding(module.path, line, private, "cross-file-private", f"private to {path}")


def _base_target(module: _Module, parts: tuple[str, ...], providers: dict[str, str]) -> _Target | None:
    if not parts:
        return None
    name, *rest = parts
    if name in module.imports:
        imported = (*module.imports[name], *rest)
        return _target(providers, imported) or ("", imported)
    if len(parts) == 1:
        return module.path, parts
    return None


def _classes(module: _Module) -> Iterator[tuple[tuple[str, ...], ast.ClassDef]]:
    pending: list[tuple[tuple[str, ...], list[ast.stmt]]] = [((), top_level_statements(module.tree.body))]
    while pending:
        owner, body = pending.pop()
        for node in body:
            if isinstance(node, ast.ClassDef):
                name = (*owner, node.name)
                yield name, node
                pending.append((name, node.body))


def _builtin_exception(parts: tuple[str, ...]) -> bool:
    if len(parts) == 1 or (len(parts) == 2 and parts[0] == "builtins"):
        candidate = vars(builtins).get(parts[-1])
        return isinstance(candidate, type) and issubclass(candidate, BaseException)
    return False


def _exception_locations(
    ancestry: dict[_Target, tuple[_Target, ...]], target: _Target,
) -> Iterator[_Target]:
    pending = [target]
    seen: set[_Target] = set()
    while pending:
        parent = pending.pop()
        if parent in seen:
            continue
        seen.add(parent)
        pending.extend(ancestry.get(parent, ()))
        if parent != target:
            yield parent


def _foreign_errors(
    modules: list[_Module], providers: dict[str, str], sources: ApiSources, root: _Target | None,
) -> Iterator[ApiFinding]:
    records, ancestry = _class_inventory(modules, providers)
    for key, node in records.items():
        path, _ = key
        if path not in sources.selected or key == root:
            continue
        if _has_foreign_ancestry(ancestry, key, root):
            yield ApiFinding(path, node.lineno, node.name, "foreign-exception",
                             f"must inherit from {sources.error_root}")


def _class_inventory(
    modules: list[_Module], providers: dict[str, str],
) -> tuple[dict[_Target, ast.ClassDef], dict[_Target, tuple[_Target, ...]]]:
    records = {}
    ancestry = {}
    for module in modules:
        for name, node in _classes(module):
            key = module.path, name
            records[key] = node
            ancestors: list[_Target] = []
            for base in node.bases:
                parts = _parts(base.value if isinstance(base, ast.Subscript) else base)
                if target := _base_target(module, parts, providers):
                    ancestors.append(target)
            ancestry[key] = tuple(ancestors)
    return records, ancestry


def _has_foreign_ancestry(
    ancestry: dict[_Target, tuple[_Target, ...]], key: _Target, root: _Target | None,
) -> bool:
    parents = set(_exception_locations(ancestry, key))
    return root not in parents and any(
        (parent, parts) not in ancestry and _builtin_exception(parts) for parent, parts in parents
    )


def _docstring_findings(module: _Module) -> Iterator[ApiFinding]:
    module_name = Path(module.path).stem
    if placeholder_docstring(module_name, ast.get_docstring(module.tree)):
        yield ApiFinding(module.path, module.tree.body[0].lineno, module_name, "placeholder-docstring",
                         "docstring only repeats the module name")
    for item in ast.walk(module.tree):
        if isinstance(item, _DEFINITIONS) and placeholder_docstring(item.name, ast.get_docstring(item)):
            yield ApiFinding(module.path, item.lineno, item.name, "placeholder-docstring",
                             "docstring only repeats the definition name")


def _loaded_names(node: ast.AST) -> Iterator[str]:
    for child in ast.walk(node):
        if isinstance(child, ast.Name) and isinstance(child.ctx, ast.Load):
            yield child.id


def _declared_names(tree: ast.Module, declarations: Declarations) -> set[str]:
    guarded = (
        node for node in top_level_statements(tree.body)
        if _main_guard(node, declarations.main_module)
    )
    return declared_exports(tree, declarations.export_list).union(
        name for node in guarded for statement in node.body for name in _loaded_names(statement)
    )


def _public_definitions(tree: ast.Module) -> Iterator[_Definition]:
    return (
        node for node in top_level_statements(tree.body)
        if isinstance(node, _DEFINITIONS) and not node.name.startswith("_")
    )


def measure_interfaces(
    root: Path, paths: list[str], *, declarations: Declarations,
) -> frozenset[tuple[str, str]]:
    """Name the definitions of each module that declare an outside interface."""
    return frozenset(
        (path, name) for path in paths
        for name in _declared_names(read_python(path, root / path).tree, declarations)
    )


def _production_modules(sources: ApiSources) -> tuple[dict[str, str], list[_Module]]:
    imports = PythonImports.from_repository(sources.root, sources.import_roots)
    paths = [path for path in sources.paths if path not in sources.tests]
    providers = {name: path for path, names in imports.identities(paths).items() for name in names}
    return providers, [_module(sources, imports, path) for path in paths]


def _interface_references(
    modules: list[_Module], providers: dict[str, str], selected: frozenset[str], root: _Target | None,
) -> tuple[list[ApiFinding], set[_Target]]:
    consumed = {root} if root is not None else set()
    rows = [row for module in modules for row in _private_references(module, providers, consumed)
            if row.path in selected]
    return rows, consumed


def measure(sources: ApiSources) -> list[ApiFinding]:
    """Find private imports, unused exports, placeholder text and exception ancestry from the AST."""
    providers, modules = _production_modules(sources)
    root = _target(providers, tuple(sources.error_root.split(".")))
    rows, used = _interface_references(modules, providers, sources.selected, root)
    for module in modules:
        if module.path in sources.selected:
            rows.extend(
                ApiFinding(module.path, node.lineno, node.name, "unused-public",
                           "no other production module imports it; use a private name")
                for node in _public_definitions(module.tree)
                if (module.path, (node.name,)) not in used
                and (module.path, node.name) not in sources.consumed
            )
            rows.extend(_docstring_findings(module))
    rows.extend(_foreign_errors(modules, providers, sources, root))
    return rows
