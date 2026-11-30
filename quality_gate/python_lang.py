"""Measure Python comments, swallowed errors, and module dependencies."""
from __future__ import annotations

import ast
import builtins
import io
import os.path
import sys
import symtable
import tokenize
from collections import Counter
from collections.abc import Callable, Iterator, Sequence
from dataclasses import dataclass
from functools import cache, partial
from importlib import import_module
from importlib._bootstrap_external import _get_supported_file_loaders
from importlib.machinery import (
    BuiltinImporter, FileFinder, FrozenImporter, ModuleSpec, PathFinder, all_suffixes,
)
from importlib.util import resolve_name, spec_from_file_location
from inspect import Signature, signature
from pathlib import Path
from runpy import run_path

from . import comments, compat_shims, module_graph, swallowed_errors
from .comments import Finding, _allowed
from .module_graph import (
    Edge, GraphSource, PythonImports, _callee_parts, _measured_path, _unresolved,
)


def _python_findings(source: Path, path: str) -> list[Finding]:
    with tokenize.open(source) as stream:
        content = stream.read()
        has_bom = stream.encoding == "utf-8-sig"
    ast.parse(content, filename=path)
    tokens = tokenize.generate_tokens(io.StringIO(content).readline)
    return [
        Finding.from_text(path, token.start[0], token.string)
        for token in tokens if token.type == tokenize.COMMENT
        and not (token.start[0] == 1 and not has_bom and _allowed("shebang", token.line.rstrip("\n")))
    ]


def measure_comments(
    context: comments.CommentSource, files: list[str],
) -> tuple[list[Finding], list[comments.ReadError]]:
    errors = (OSError, SyntaxError, tokenize.TokenError, ValueError)
    read = partial(comments._python_findings, read=_python_findings)
    return comments.read_files(context.root, files, read, errors)


_BROAD_EXCEPTIONS = {"Exception", "BaseException"}


def _broad_exception(node: ast.expr) -> bool:
    match node:
        case ast.Name(id=name) | ast.Attribute(value=ast.Name(id="builtins"), attr=name):
            return name in _BROAD_EXCEPTIONS
        case ast.Tuple(elts=items):
            return any(_broad_exception(item) for item in items)
    return False


def _discard_statement(statement: ast.stmt) -> str | None:
    match statement:
        case ast.Pass():
            return "pass"
        case ast.Continue():
            return "continue"
        case ast.Expr(value=ast.Constant(value=value)) if value is Ellipsis:
            return "..."
    return None


def _swallowed_handler(path: str, handler: ast.ExceptHandler) -> swallowed_errors.Finding | None:
    exception = handler.type
    if exception is not None and not _broad_exception(exception):
        return None
    body = [_discard_statement(statement) for statement in handler.body]
    if None in body:
        return None
    clause = "bare except" if exception is None else f"except {ast.unparse(exception)}"
    construct = f"{clause}: {'; '.join(body)}"
    return swallowed_errors.Finding(path, handler.lineno, "python", construct, ast.dump(handler))


def _python_swallowed(source: Path, path: str) -> list[swallowed_errors.Finding]:
    with tokenize.open(source) as stream:
        tree = ast.parse(stream.read(), filename=path)
    return [
        row for node in ast.walk(tree)
        if isinstance(node, ast.ExceptHandler) and (row := _swallowed_handler(path, node)) is not None
    ]


def measure_swallowed_errors(
    context: comments.CommentSource, files: list[str],
) -> tuple[list[swallowed_errors.Finding], list[comments.ReadError]]:
    return comments.read_files(
        context.root, files, _python_swallowed, (OSError, SyntaxError, ValueError, RecursionError),
    )


def _repository_finder() -> Callable[[str, Sequence[str]], ModuleSpec]:
    """Use CPython's ordered lookup with a directory cache for this extraction.

    The returned finder collects fixed namespace portions from the supplied paths.
    """
    loaders = _get_supported_file_loaders()

    class RepositoryFinder(PathFinder):
        _path_importer_cache = staticmethod(cache(
            lambda path: FileFinder(path, *loaders)
        ))

    return RepositoryFinder._get_spec


@dataclass(frozen=True)
class _PythonDiscovery:
    imports: PythonImports
    find: Callable[[str, Sequence[str]], ModuleSpec]

    def spec(self, name: str, directories: Sequence[str] | None) -> ModuleSpec | None:
        for part in name.split("."):
            if not directories:
                return None
            spec = self.find(part, directories)
            directories = spec.submodule_search_locations
        return spec if spec.loader is not None or directories else None

    def origin(self, name: str, directories: Sequence[str] | None) -> str | None:
        if name == "*" or (spec := self.spec(name, directories)) is None:
            return None
        return spec.origin


def _from_base(
    imports: PythonImports, source: Path, node: ast.ImportFrom,
) -> tuple[str, list[str]] | None:
    if not node.level:
        assert node.module is not None
        return node.module, imports.directories(source)
    return _relative_base(imports, source, node.module, node.level)


def _relative_base(
    imports: PythonImports, source: Path, module: str | None, level: int,
) -> tuple[str, list[str]] | None:
    package = imports.package(source)
    if level > len(package):
        return None
    prefix = package[:len(package) - level + 1]
    root = source.parents[len(package)]
    return ".".join((*prefix, module) if module else prefix), [str(imports.root / root)]


def _from_origins(
    discovery: _PythonDiscovery, path: Path, node: ast.ImportFrom, paths: dict[str, str],
) -> Iterator[str | None]:
    base = _from_base(discovery.imports, path, node)
    if base is None or (parent := discovery.spec(*base)) is None:
        return
    for alias in node.names:
        child = discovery.origin(alias.name, parent.submodule_search_locations)
        yield child if child in paths else parent.origin


def _import_origins(
    discovery: _PythonDiscovery, source: str, node: ast.Import | ast.ImportFrom, paths: dict[str, str],
) -> Iterator[str | None]:
    path = Path(source)
    if isinstance(node, ast.ImportFrom):
        yield from _from_origins(discovery, path, node, paths)
    else:
        directories = discovery.imports.directories(path)
        for alias in node.names:
            yield discovery.origin(alias.name, directories)


_PATH_LOADERS = {
    "runpy.run_path": (signature(run_path), "path_name"),
    "importlib.util.spec_from_file_location": (signature(spec_from_file_location), "location"),
}
_LOADER_NAMES = {target.rsplit(".", 1)[1] for target in _PATH_LOADERS}
_LOADER_MODULES = {target.rsplit(".", 1)[0] for target in _PATH_LOADERS}
_LOADER_HEADS = {module.split(".", 1)[0] for module in _LOADER_MODULES}
_IMPORTS = (ast.Import, ast.ImportFrom)
_ANNOTATION_FIELDS = ("annotation", "returns", "bound", "default_value")


def _assigned_loader_symbols(table: symtable.SymbolTable) -> Iterator[tuple[str, str]]:
    tables = [table]
    for scope in tables:
        tables.extend(scope.get_children())
        for head in _LOADER_HEADS.intersection(scope.get_identifiers()):
            symbol = scope.lookup(head)
            if symbol.is_assigned() or symbol.is_parameter():
                yield head, f"{head!r} has another binding in {scope.get_type()} scope"


def _loader_writes(nodes: list[ast.AST]) -> set[str]:
    written = {
        node.id for node in nodes
        if isinstance(node, ast.Name) and isinstance(node.ctx, (ast.Store, ast.Del))
    }
    return _LOADER_HEADS & written


def _imported_heads(imports: list[ast.Import | ast.ImportFrom]) -> Counter[str]:
    return Counter(alias.asname or alias.name.split(".", 1)[0] for node in imports for alias in node.names)


def _loader_binding_refusals(
    table: symtable.SymbolTable, nodes: list[ast.AST], imports: list[ast.Import | ast.ImportFrom],
) -> dict[str, str]:
    imported = _imported_heads(imports)
    if imported["*"]:
        return dict.fromkeys(_LOADER_HEADS, "a star import can bind the loader name")
    repeated = {head for head in _LOADER_HEADS if imported[head] > 1}
    return {
        **{head: f"{head!r} has another assignment or deletion binding" for head in _loader_writes(nodes)},
        **dict(_assigned_loader_symbols(table)),
        **{head: f"{head!r} has more than one import binding" for head in repeated},
    }


def _loader_import_positions(tree: ast.Module) -> dict[str, int]:
    return {
        alias.name: index
        for index, node in enumerate(tree.body) if isinstance(node, ast.Import)
        for alias in node.names if alias.asname is None and alias.name in _LOADER_MODULES
    }


def _call_arguments(call: ast.Call, parameters: Signature) -> dict[str, ast.expr]:
    if any(isinstance(arg, ast.Starred) for arg in call.args):
        raise TypeError("positional argument unpacking")
    keywords = {}
    for arg in call.keywords:
        if arg.arg is None:
            raise TypeError("keyword argument unpacking")
        if arg.arg in keywords:
            raise TypeError(f"repeated keyword argument {arg.arg!r}")
        keywords[arg.arg] = arg.value
    return parameters.bind(*call.args, **keywords).arguments


def _path_operand(call: ast.Call, target: str) -> ast.expr | None:
    loader_signature, parameter = _PATH_LOADERS[target]
    return _call_arguments(call, loader_signature).get(parameter)


def _string_literal(node: ast.expr | None) -> str | None:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    return None


def _in_annotation(node: ast.AST, parents: dict[ast.AST, ast.AST]) -> bool:
    while (parent := parents.get(node)) is not None:
        fields = ("value",) if isinstance(parent, ast.TypeAlias) else _ANNOTATION_FIELDS
        if any(getattr(parent, field, None) is node for field in fields):
            return True
        node = parent
    return False


def _measured_loader_shadows(modules: list[str]) -> dict[str, str]:
    module_files = {head + suffix: head for head in _LOADER_HEADS for suffix in all_suffixes()}
    shadows: dict[str, str] = {}
    for module in modules:
        path = Path(module)
        heads = _LOADER_HEADS.intersection(path.parts[:-1])
        if path.name in module_files:
            heads.add(module_files[path.name])
        for head in heads:
            shadows.setdefault(head, module)
    return shadows


def _loader_shadow(
    discovery: _PythonDiscovery, source: str, head: str, measured: dict[str, str],
) -> str | None:
    if head in measured:
        return measured[head]
    imports = discovery.imports
    spec = discovery.spec(head, imports.directories(Path(source)))
    if spec is None:
        return None
    if spec.origin is not None:
        return os.path.relpath(spec.origin, imports.root)
    assert spec.submodule_search_locations is not None
    return os.path.relpath(next(iter(spec.submodule_search_locations)), imports.root)


def _resolve_path_load(
    root: Path, source: str, paths: dict[str, str], call: ast.Call, target: str,
) -> tuple[str | None, str | None]:
    try:
        value = _string_literal(_path_operand(call, target))
    except TypeError as error:
        return None, f"invalid loader arguments ({error})"
    if value is None:
        return None, "the path argument must be an unambiguous string literal"
    module = _measured_path(root, source, paths, value)
    if module is None:
        return None, f"path {value!r} does not resolve to a measured module"
    return module, None


def _loader_import_refusals(
    discovery: _PythonDiscovery, source: str, binding_refusals: dict[str, str],
    shadow_modules: dict[str, str], positions: dict[str, int],
) -> dict[str, str]:
    refusals = {}
    for module in sorted(_LOADER_MODULES):
        head = module.split(".", 1)[0]
        if head in binding_refusals:
            refusals[module] = binding_refusals[head]
        elif module not in positions:
            refusals[module] = f"requires a direct, unaliased top-level import {module}"
        elif (shadow := _loader_shadow(discovery, source, head, shadow_modules)) is not None:
            refusals[module] = f"repository module or package {shadow!r} provides {head!r}"
    return refusals


@dataclass(frozen=True)
class _LoaderReference:
    node: ast.Name | ast.Attribute
    call: ast.Call | None
    statement: int
    target: str
    in_annotation: bool


def _reference_at(
    node: ast.Name | ast.Attribute, parents: dict[ast.AST, ast.AST], index: int,
) -> Iterator[_LoaderReference]:
    name = node.id if isinstance(node, ast.Name) else node.attr
    if name not in _LOADER_NAMES:
        return
    parent = parents.get(node)
    call = parent if isinstance(parent, ast.Call) and parent.func is node else None
    target = ".".join(_callee_parts(node)) or name
    yield _LoaderReference(node, call, index, target, _in_annotation(node, parents))


def _loader_references(tree: ast.Module) -> Iterator[_LoaderReference]:
    for index, statement in enumerate(tree.body):
        nodes = list(ast.walk(statement))
        parents = {child: node for node in nodes for child in ast.iter_child_nodes(node)}
        for node in nodes:
            if isinstance(node, (ast.Name, ast.Attribute)):
                yield from _reference_at(node, parents, index)


def _loader_reference_refusal(
    reference: _LoaderReference, positions: dict[str, int], import_refusals: dict[str, str],
) -> str | None:
    if reference.in_annotation:
        return "the loader reference is inside an annotation"
    if reference.call is None:
        return "the loader is not called directly"
    if reference.target not in _PATH_LOADERS:
        return "the call does not use a canonical loader spelling"
    module = reference.target.rsplit(".", 1)[0]
    if module in import_refusals:
        return import_refusals[module]
    if positions[module] >= reference.statement:
        return f"import {module} must occur before the enclosing top-level statement"
    return None


def _path_loads(
    discovery: _PythonDiscovery, source: str, paths: dict[str, str], facts: _PythonSource,
    shadow_modules: dict[str, str], outside: list[dict],
) -> Iterator[Edge]:
    positions = facts.positions
    import_refusals = _loader_import_refusals(discovery, source, facts.refusals, shadow_modules, positions)
    for reference in facts.references:
        target = reference.target
        reason = _loader_reference_refusal(reference, positions, import_refusals)
        if reason is None:
            assert reference.call is not None
            module, reason = _resolve_path_load(discovery.imports.root, source, paths, reference.call, target)
            if module is not None:
                yield Edge(source, module, reference.node.lineno, "path-load")
                continue
        outside.append(_unresolved(
            source, reference.node.end_lineno, "path-load", target, reason,
            f"unresolved path load {target}: {reason}",
        ))


def _from_loader_diagnostics(source: str, imports: list[ast.Import | ast.ImportFrom]) -> Iterator[dict]:
    reason = "a from import does not bind the loader module"
    return (
        _unresolved(source, node.lineno, "path-load", alias.name, reason,
                    f"unresolved path load {alias.name}: {reason}")
        for node in imports if isinstance(node, ast.ImportFrom)
        for alias in node.names if alias.name in _LOADER_NAMES
    )


_MODULE_IMPORTS = {("import_module",), ("importlib", "import_module")}
_MODULE_IMPORT_SIGNATURE = signature(import_module)


def _dynamic_import_base(
    imports: PythonImports, source: Path, call: ast.Call,
) -> tuple[str, list[str]] | None:
    arguments = _call_arguments(call, _MODULE_IMPORT_SIGNATURE)
    name = _string_literal(arguments["name"])
    if name is None:
        raise ValueError("module name must be a string literal")
    if not name.startswith("."):
        return name, imports.directories(source)
    package = arguments.get("package")
    if isinstance(package, ast.Name) and package.id == "__package__":
        module = name.lstrip(".")
        return _relative_base(imports, source, module, len(name) - len(module))
    package_name = _string_literal(package)
    if package_name is not None:
        return resolve_name(name, package_name), imports.directories(source)
    raise ValueError("relative import requires __package__ or a literal package name")


def _dynamic_import_edges(
    discovery: _PythonDiscovery, source: str, calls: list[ast.Call], paths: dict[str, str],
    refusals: list[dict],
) -> Iterator[Edge]:
    for call in calls:
        try:
            base = _dynamic_import_base(discovery.imports, Path(source), call)
        except (TypeError, ValueError, ImportError) as error:
            refusals.append(_unresolved(
                source, call.lineno, "import", ".".join(_callee_parts(call.func)),
                str(error), f"dynamic import not measured: {error}",
            ))
            continue
        if base is not None and (origin := discovery.origin(*base)) in paths:
            yield Edge(source, paths[origin], call.lineno)


@dataclass(frozen=True)
class _PythonSource:
    imports: list[ast.Import | ast.ImportFrom]
    positions: dict[str, int]
    refusals: dict[str, str]
    references: list[_LoaderReference]
    dynamic_imports: list[ast.Call]


def _extract_python(root: Path, source: str) -> _PythonSource:
    tree, table = module_graph._parse_source(root, source)
    nodes = list(ast.walk(tree))
    imports = [node for node in nodes if isinstance(node, _IMPORTS)]
    return _PythonSource(
        imports, _loader_import_positions(tree), _loader_binding_refusals(table, nodes, imports),
        list(_loader_references(tree)),
        [
            node for node in nodes
            if isinstance(node, ast.Call) and _callee_parts(node.func) in _MODULE_IMPORTS
        ],
    )


def _python_edges(
    imports: PythonImports, python_modules: list[str], literal_paths: dict[str, str],
    shadow_modules: dict[str, str], outside: list[dict], refusals: list[dict],
) -> Iterator[Edge]:
    imports.identities(python_modules)
    discovery = _PythonDiscovery(imports, _repository_finder())
    paths = {str(imports.root / module): module for module in python_modules}
    for source in sorted(python_modules):
        facts = _extract_python(imports.root, source)
        yield from (
            Edge(source, paths[origin], node.lineno)
            for node in facts.imports
            for origin in _import_origins(discovery, source, node, paths)
            if origin in paths
        )
        yield from _dynamic_import_edges(discovery, source, facts.dynamic_imports, paths, refusals)
        outside.extend(_from_loader_diagnostics(source, facts.imports))
        yield from _path_loads(
            discovery, source, literal_paths, facts, shadow_modules, outside,
        )


def measure_edges(graph: GraphSource, sources: list[str], _prepared: dict | None) -> Iterator[Edge]:
    imports = PythonImports.from_repository(graph.root, graph.evidence.python_import_roots)
    return _python_edges(imports, sources, graph.paths, _measured_loader_shadows(graph.modules),
                         graph.evidence.unresolved, graph.evidence.reader_refusals)


@dataclass(frozen=True)
class _ImportedSymbol:
    source: str
    statement: ast.ImportFrom
    name: str


_ShimBinding = bool | _ImportedSymbol | None
_PYTHON_BUILTINS = dict.fromkeys(vars(builtins), False)


def _shim_python_tree(source: Path, path: str) -> list[tuple[str, ast.Module]]:
    with tokenize.open(source) as stream:
        return [(path, ast.parse(stream.read(), filename=path))]


def _exported_shim_names(tree: ast.Module) -> set[str]:
    names: set[str] = set()
    for statement in tree.body:
        match statement:
            case (
                ast.Assign(targets=[ast.Name(id="__all__")], value=value)
                | ast.AnnAssign(target=ast.Name(id="__all__"), value=value)
            ):
                names = _shim_string_items(value)
            case (
                ast.AugAssign(target=ast.Name(id="__all__"), op=ast.Add(), value=value)
                | ast.Expr(value=ast.Call(
                    func=ast.Attribute(value=ast.Name(id="__all__"), attr="extend"),
                    args=[value], keywords=[],
                ))
            ):
                names.update(_shim_string_items(value))
            case ast.Expr(value=ast.Call(
                func=ast.Attribute(value=ast.Name(id="__all__"), attr="append"),
                args=[ast.Constant(value=str() as name)], keywords=[],
            )):
                names.add(name)
    return names


def _shim_string_items(value: ast.expr | None) -> set[str]:
    match value:
        case ast.List(elts=items) | ast.Tuple(elts=items):
            return {name for item in items if (name := _string_literal(item)) is not None}
        case ast.BinOp(left=left, op=ast.Add(), right=right):
            return _shim_string_items(left) | _shim_string_items(right)
    return set()


def _shim_name_targets(target: ast.expr) -> Iterator[str]:
    match target:
        case ast.Name(id=name):
            yield name
        case ast.Tuple(elts=items) | ast.List(elts=items):
            for item in items:
                yield from _shim_name_targets(item)
        case ast.Starred(value=value):
            yield from _shim_name_targets(value)


def _shim_assignment(
    statement: ast.stmt,
) -> tuple[list[ast.expr], ast.expr | None]:
    match statement:
        case ast.Assign(targets=targets, value=value):
            return targets, value
        case ast.AnnAssign(target=target, value=ast.expr() as value):
            return [target], value
        case ast.AugAssign(target=target):
            return [target], None
    return [], None


def _shim_assigned_value(value: ast.expr | None) -> bool | str | None:
    match value:
        case ast.Name(id=name):
            return name
        case ast.Lambda():
            return True
        case ast.Constant() | ast.Tuple() | ast.List() | ast.Dict() | ast.Set():
            return False
    return None


def _shim_assignments(statement: ast.stmt) -> Iterator[tuple[str, bool | str | None]]:
    targets, value = _shim_assignment(statement)
    binding = _shim_assigned_value(value)
    for target in targets:
        for name in _shim_name_targets(target):
            yield name, binding if isinstance(target, ast.Name) or binding is False else None


def _shim_ordinary_bindings(statement: ast.stmt) -> Iterator[tuple[str, bool | str | None]]:
    match statement:
        case ast.FunctionDef(name=name) | ast.AsyncFunctionDef(name=name) | ast.ClassDef(name=name):
            yield name, True
        case ast.Import(names=imports):
            for item in imports:
                yield item.asname or item.name.split(".")[0], False
        case _:
            yield from _shim_assignments(statement)


def _shim_import_bindings(
    path: str, statement: ast.ImportFrom, exported: set[str], names: dict[str, _ShimBinding],
) -> Iterator[tuple[compat_shims.Finding, _ShimBinding]]:
    for item in statement.names:
        name = item.asname or item.name
        binding = _ImportedSymbol(path, statement, item.name)
        names[name] = binding
        if name != item.name and name in exported:
            yield compat_shims.Finding(path, statement.lineno, name, item.name), binding


def _shim_deleted_names(statement: ast.Delete) -> Iterator[str]:
    for target in statement.targets:
        yield from _shim_name_targets(target)


def _shim_python_bindings(
    path: str, tree: ast.Module,
) -> tuple[dict[str, _ShimBinding], list[tuple[compat_shims.Finding, _ShimBinding]]]:
    names: dict[str, _ShimBinding] = {}
    candidates = []
    exported = _exported_shim_names(tree)
    for statement in tree.body:
        if isinstance(statement, ast.ImportFrom):
            candidates.extend(_shim_import_bindings(path, statement, exported, names))
        elif isinstance(statement, ast.Delete):
            for name in _shim_deleted_names(statement):
                names.pop(name, None)
        else:
            candidates.extend(_record_shim_bindings(path, statement, names))
    return names, candidates


def _record_shim_bindings(
    path: str, statement: ast.stmt, names: dict[str, _ShimBinding],
) -> Iterator[tuple[compat_shims.Finding, _ShimBinding]]:
    for name, original in _shim_ordinary_bindings(statement):
        if isinstance(original, str):
            binding = names.get(original, _PYTHON_BUILTINS.get(original))
            if name != original:
                yield compat_shims.Finding(path, statement.lineno, name, original), binding
        else:
            binding = original
        names[name] = binding


def _shim_import_search(discovery: _PythonDiscovery, name: str, directories: list[str]) -> ModuleSpec | None:
    spec = BuiltinImporter.find_spec(name) or FrozenImporter.find_spec(name)
    external = [directory for directory in sys.path if Path(directory).is_absolute()]
    return spec or discovery.spec(name, [*directories, *external])


def _shim_module_spec(
    discovery: _PythonDiscovery, reference: _ImportedSymbol,
) -> tuple[str, ModuleSpec | None]:
    base = _from_base(discovery.imports, Path(reference.source), reference.statement)
    if base is None:
        return "", None
    name, directories = base
    if reference.statement.level:
        return name, discovery.spec(name, directories)
    return name, _shim_import_search(discovery, name, directories)


def _external_shim_binding(spec: ModuleSpec, target: str) -> bool | None:
    if spec.origin is None or not spec.origin.endswith(".py"):
        return None
    try:
        (_, tree), = _shim_python_tree(Path(spec.origin), spec.origin)
    except (OSError, SyntaxError, ValueError, RecursionError):
        return None
    bindings, _ = _shim_python_bindings(spec.origin, tree)
    return False if isinstance(bindings.get(target), bool) else None


def _repository_shim_module(spec: ModuleSpec, root: Path) -> bool:
    locations = spec.submodule_search_locations or ()
    return any(Path(directory).is_relative_to(root) for directory in locations) or bool(
        spec.origin and Path(spec.origin).resolve().is_relative_to(root)
    )


def _unmeasured_shim_import(
    module: str, spec: ModuleSpec, target: str, root: Path,
) -> bool | None:
    if _repository_shim_module(spec, root):
        return None
    loaded = sys.modules.get(module)
    if loaded is not None and target in vars(loaded):
        return False
    return _external_shim_binding(spec, target)


def _shim_python_target(
    binding: _ShimBinding, discovery: _PythonDiscovery, modules: dict[str, dict[str, _ShimBinding]],
) -> bool | None:
    seen = set()
    while isinstance(binding, _ImportedSymbol):
        module, spec = _shim_module_spec(discovery, binding)
        if spec is None:
            return None
        if spec.origin not in modules:
            return _unmeasured_shim_import(module, spec, binding.name, discovery.imports.root)
        key = (spec.origin, binding.name)
        if key in seen:
            return None
        seen.add(key)
        binding = modules[spec.origin].get(binding.name)
    return binding


def measure_compat_shims(
    context: compat_shims.Source, files: list[str],
) -> tuple[list[compat_shims.Finding], list[comments.ReadError]]:
    imports = PythonImports(context.root, context.python_import_roots)
    discovery = _PythonDiscovery(imports, _repository_finder())
    trees, errors = comments.read_files(
        context.root, files, _shim_python_tree, (OSError, SyntaxError, ValueError, RecursionError),
    )
    modules, candidates = {}, []
    for path, tree in trees:
        bindings, rows = _shim_python_bindings(path, tree)
        modules[str(context.root / path)] = bindings
        candidates.extend(rows)
    findings = []
    for row, binding in candidates:
        match _shim_python_target(binding, discovery, modules):
            case True:
                findings.append(row)
            case None:
                errors.append(row.unmeasured())
    return findings, errors
