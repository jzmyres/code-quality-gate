"""Read names bound by Python syntax without importing the source."""
from __future__ import annotations

import ast
from collections.abc import Iterable, Iterator
from pathlib import Path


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


def definition_names(path: Path) -> Iterator[tuple[str, str]]:
    """Read definitions and assignment targets in module and class scopes."""
    try:
        tree = ast.parse(path.read_bytes(), filename=str(path))
    except SyntaxError as error:
        raise ValueError(str(error)) from error
    yield from _scope_definitions(tree, "")
