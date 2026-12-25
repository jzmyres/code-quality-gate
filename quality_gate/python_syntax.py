"""Read names bound by Python syntax without importing the source."""
from __future__ import annotations

import ast
import io
import tokenize
from collections.abc import Callable, Iterable, Iterator
from pathlib import Path
from typing import ClassVar, Final, NamedTuple

from .graph_evidence import SourceReadError


DICT_GET = dict.get.__name__
SUBPROCESS_LAUNCHES = frozenset({
    "subprocess.Popen", "subprocess.run", "subprocess.call",
    "subprocess.check_call", "subprocess.check_output",
})
PYTHON_EVALUATORS = frozenset("eval exec".split())
PYTHON_NAMESPACE_FIELDS = frozenset({
    "__builtins__", "__dict__", "__getattribute__", "__globals__", "f_globals", "modules",
})


type NodeHandlers = dict[type[ast.AST], Callable[..., None]]


def syntax_handlers(
    function: Callable[..., None],
    class_def: Callable[..., None],
    assign: Callable[..., None],
    call: Callable[..., None],
) -> NodeHandlers:
    """Map function, class, assignment and call AST nodes to their walker handlers."""
    return {
        ast.FunctionDef: function,
        ast.AsyncFunctionDef: function,
        ast.ClassDef: class_def,
        ast.Assign: assign,
        ast.AnnAssign: assign,
        ast.Call: call,
    }


class AstWalker:
    """Walk syntax children, dispatching each node type to its handler in the subclass table."""

    _handlers: ClassVar[NodeHandlers] = {}

    def walk(self, node: ast.AST) -> None:
        """Visit NODE through its type handler, or walk its children when it has none."""
        handler = self._handlers.get(type(node))
        if handler is None:
            self._walk_children(node)
        else:
            handler(self, node)

    def _walk_children(self, node: ast.AST) -> None:
        for child in ast.iter_child_nodes(node):
            self.walk(child)


class PythonImports(AstWalker):
    """Collect import bindings in a lexical scope."""

    def __init__(self, body: list[ast.stmt]) -> None:
        self.names: dict[str, str] = {}
        for statement in body:
            self.walk(statement)

    def _import(self, node: ast.Import) -> None:
        """Record direct module imports and their bound local names."""
        for alias in node.names:
            module = alias.name.split(".")[0]
            self.names[alias.asname or module] = alias.name if alias.asname else module

    def _import_from(self, node: ast.ImportFrom) -> None:
        """Record imported members and their bound local names."""
        for alias in node.names:
            self.names[alias.asname or alias.name] = f"{'.' * node.level}{node.module}.{alias.name}"

    def _function_def(self, node: ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef) -> None:
        """Leave nested imports to their own scope."""
        return None

    _handlers: ClassVar[NodeHandlers] = {
        ast.Import: _import,
        ast.ImportFrom: _import_from,
        ast.FunctionDef: _function_def,
        ast.AsyncFunctionDef: _function_def,
        ast.ClassDef: _function_def,
    }


class _PythonSource(NamedTuple):
    """Keep syntax and the decoded text used to produce it."""

    tree: ast.Module
    text: str
    encoding: str


def _source_text(path: str, source: bytes | Path | str) -> tuple[str, str]:
    try:
        if isinstance(source, str):
            return source, "utf-8"
        if isinstance(source, Path):
            with source.open("rb") as binary:
                source = binary.read()
        buffer = io.BytesIO(source)
        encoding, _ = tokenize.detect_encoding(buffer.readline)
        buffer.seek(0)
        with io.TextIOWrapper(buffer, encoding=encoding) as stream:
            return stream.read(), encoding
    except OSError as error:
        raise SourceReadError(f"{path}: {error}", stage="preparation") from error
    except (SyntaxError, ValueError, LookupError) as error:
        raise SourceReadError(f"{path}: {error}") from error


def _transparent_block(statement: ast.stmt) -> bool:
    return (
        isinstance(statement, ast.If) and not statement.orelse
        and isinstance(statement.test, ast.Constant) and statement.test.value is True
    )


def top_level_statements(statements: list[ast.stmt]) -> list[ast.stmt]:
    """Return STATEMENTS with top-level transparent blocks replaced by their bodies."""
    result: list[ast.stmt] = []
    for statement in statements:
        if isinstance(statement, ast.If) and _transparent_block(statement):
            result.extend(top_level_statements(statement.body))
        else:
            result.append(statement)
    return result


def read_python(path: str, source: bytes | Path | str) -> _PythonSource:
    """Parse Python from disk, revision bytes, or previously decoded text."""
    text, encoding = _source_text(path, source)
    try:
        tree = ast.parse(text, filename=path)
    except SyntaxError as error:
        raise SourceReadError(f"{path}: {error}", line=error.lineno or 1) from error
    except (ValueError, RecursionError, MemoryError) as error:
        reason = str(error) or type(error).__name__
        raise SourceReadError(f"{path}: {reason}") from error
    return _PythonSource(tree, text, encoding)


def is_private_name(name: str) -> bool:
    """Recognize underscore-prefixed identifiers while preserving Python's special method names."""
    return name.startswith("_") and not (name.startswith("__") and name.endswith("__"))


def is_private_component(name: str) -> bool:
    """Name a component that keeps a subject non-public: not an identifier, or underscore-private."""
    return not name.isidentifier() or is_private_name(name)


def assignment_names(target: ast.AST) -> Iterator[str]:
    """Yield bare names bound by a possibly unpacked assignment target."""
    match target:
        case ast.Name(id=name):
            yield name
        case ast.Tuple() | ast.List() | ast.Starred():
            for child in ast.iter_child_nodes(target):
                yield from assignment_names(child)


def _assigned_definitions(
    node: ast.Assign | ast.AnnAssign | ast.AugAssign, owner: str,
) -> Iterator[tuple[str, str]]:
    targets = node.targets if isinstance(node, ast.Assign) else [node.target]
    for target in targets:
        for name in assignment_names(target):
            yield name, owner


def _child_definitions(nodes: Iterable[ast.AST], owner: str) -> Iterator[tuple[str, str]]:
    for node in nodes:
        yield from _scope_definitions(node, owner)


def _scope_definitions(node: ast.AST, owner: str) -> Iterator[tuple[str, str]]:
    match node:
        case ast.FunctionDef(name=name) | ast.AsyncFunctionDef(name=name):
            yield name, owner
        case ast.ClassDef(name=name):
            yield name, owner
            scope = f"{owner}.{name}" if owner else name
            yield from _child_definitions(node.body, scope)
        case ast.Assign() | ast.AnnAssign() | ast.AugAssign():
            yield from _assigned_definitions(node, owner)
        case _:
            yield from _child_definitions(ast.iter_child_nodes(node), owner)


def definition_names(root: Path, path: str) -> Iterator[tuple[str, str]]:
    """Read definitions and assignment targets in module and class scopes."""
    tree = read_python(path, root / path).tree
    yield from _scope_definitions(tree, "")


def _declared_string_items(value: ast.expr | None) -> set[str]:
    match value:
        case ast.List(elts=items) | ast.Tuple(elts=items) | ast.Set(elts=items):
            return {
                item.value for item in items
                if isinstance(item, ast.Constant) and isinstance(item.value, str)
            }
        case ast.BinOp(left=left, op=ast.Add(), right=right):
            return _declared_string_items(left) | _declared_string_items(right)
    return set()


EXPORT_LIST: Final = "__all__"


def declared_exports(tree: ast.Module, export_list: str = EXPORT_LIST) -> set[str]:
    """Read the names a module declares in its export list."""
    names: set[str] = set()
    for statement in top_level_statements(tree.body):
        match statement:
            case (
                ast.Assign(targets=[ast.Name(id=target)], value=value)
                | ast.AnnAssign(target=ast.Name(id=target), value=value)
            ) if target == export_list:
                names = _declared_string_items(value)
            case (
                ast.AugAssign(target=ast.Name(id=target), op=ast.Add(), value=value)
                | ast.Expr(value=ast.Call(
                    func=ast.Attribute(value=ast.Name(id=target), attr="extend"),
                    args=[value], keywords=[],
                ))
            ) if target == export_list:
                names.update(_declared_string_items(value))
            case ast.Expr(value=ast.Call(
                func=ast.Attribute(value=ast.Name(id=target), attr="append"),
                args=[ast.Constant(value=str() as name)], keywords=[],
            )) if target == export_list:
                names.add(name)
    return names
