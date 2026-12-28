"""Find the literal data a Python expression may hold, without running its source.

A name holds what every binding in its scope gives it. Anything the source does not spell out is
'_COMPUTED', so a caller can tell a known value from one it cannot name.
"""
from __future__ import annotations

import ast
import operator
from collections import defaultdict
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass
from itertools import chain
from types import EllipsisType, MappingProxyType

from .python_syntax import DICT_GET


@dataclass(frozen=True)
class _Computed:
    """A value the source does not spell out."""


@dataclass(frozen=True)
class _Items:
    """A sequence: the values at each known position, then those that may stand after them."""

    elements: tuple[_Values, ...] = ()
    rest: _Values = frozenset()


@dataclass(frozen=True)
class _Table:
    """A mapping as pairs of the values its key and its item may hold."""

    entries: tuple[tuple[_Values, _Values], ...]


type _Leaf = str | bytes | int | float | complex | EllipsisType | None
type _Value = _Leaf | _Computed | _Items | _Table
type _Values = frozenset[_Value]

_COMPUTED: _Values = frozenset((_Computed(),))
_SCOPES = (
    ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda,
    ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp,
)
_MUTATORS = {name for kind in (list, dict, set) for name in dir(kind)} - {
    name for kind in (tuple, str, frozenset, MappingProxyType) for name in dir(kind)
}


def _pair(entry: tuple[_Values, _Values]) -> _Values:
    return frozenset((_Items(entry),))


_TABLE_READS: dict[str, Callable[[tuple[_Values, _Values]], _Values]] = {
    "keys": operator.itemgetter(0),
    "values": operator.itemgetter(1),
    "items": _pair,
}


def _union(groups: Iterable[_Values]) -> _Values:
    return frozenset[_Value]().union(*groups)


def _members(value: _Value) -> _Values:
    """Return what iterating over VALUE yields."""
    if isinstance(value, _Items):
        return _union((*value.elements, value.rest))
    if isinstance(value, _Table):
        return _union(key for key, _item in value.entries)
    return _COMPUTED


def _element(items: _Items, key: _Value) -> _Values:
    if not isinstance(key, int):
        return _members(items)
    return items.elements[key] if key < len(items.elements) else items.rest


def _selected(container: _Value, keys: _Values) -> _Values:
    """Return what CONTAINER holds under KEYS: everything, under a computed key."""
    if isinstance(container, _Items):
        return _union(_element(container, key) for key in keys)
    if isinstance(container, _Table):
        return _union(
            item for names, item in container.entries if names & keys | _COMPUTED & (names | keys)
        )
    return _COMPUTED


def _concatenated(lefts: _Values, rights: _Values) -> _Values:
    joined: set[_Value] = set()
    for left in lefts:
        for right in rights:
            if not isinstance(left, _Items):
                joined.add(_Computed())
            elif isinstance(right, _Items) and not left.rest:
                joined.add(_Items(left.elements + right.elements, right.rest))
            else:
                joined.add(_Items(left.elements, left.rest | _members(right)))
    return frozenset(joined)


def binding_name(node: ast.AST) -> str | None:
    """Return the name NODE binds by assignment, exception handling or pattern matching."""
    match node:
        case ast.Name(id=name, ctx=ast.Store() | ast.Del()):
            return name
        case ast.ExceptHandler(name=name) | ast.MatchAs(name=name) | ast.MatchStar(name=name):
            return name
        case ast.MatchMapping(rest=name):
            return name
        case _:
            return None


def _declared_name(node: ast.AST) -> str | None:
    match node:
        case ast.FunctionDef(name=name) | ast.AsyncFunctionDef(name=name) | ast.ClassDef(name=name):
            return name
        case ast.arg(arg=name):
            return name
        case ast.alias(name=name, asname=alias):
            return alias or name.partition(".")[0]
    return None


def _own_nodes(scope: ast.AST) -> Iterator[ast.AST]:
    """Walk SCOPE up to the scopes nested in it, passing annotations that bind nothing."""
    pending = list(ast.iter_child_nodes(scope))
    while pending:
        node = pending.pop()
        if isinstance(node, ast.AnnAssign) and node.value is None:
            continue
        yield node
        if not isinstance(node, _SCOPES):
            pending.extend(ast.iter_child_nodes(node))


def _unpacked(target: ast.AST, value: ast.expr) -> Iterator[tuple[ast.AST, ast.expr]]:
    """Pair each name in TARGET with the expression that selects its part of VALUE."""
    if not isinstance(target, (ast.Tuple, ast.List)):
        yield target, value
    elif not any(isinstance(part, ast.Starred) for part in target.elts):
        for index, part in enumerate(target.elts):
            yield from _unpacked(part, ast.Subscript(value, ast.Constant(index)))


def _assignments(node: ast.AST) -> Iterator[tuple[ast.AST, ast.expr]]:
    """Pair each target NODE assigns with the expression it receives."""
    match node:
        case ast.Assign(targets=targets, value=value):
            for target in targets:
                yield from _unpacked(target, value)
        case ast.AnnAssign(value=ast.expr() as value) | ast.NamedExpr(value=value):
            yield node.target, value
        case ast.For() | ast.AsyncFor() | ast.comprehension():
            iterator = ast.Subscript(ast.List([ast.Starred(node.iter)]), ast.Name(""))
            yield from _unpacked(node.target, iterator)
        case ast.AugAssign(target=ast.Name(id=name) as target, op=operation, value=value):
            yield target, ast.BinOp(ast.Name(name), operation, value)


def _changed(node: ast.AST) -> tuple[ast.expr, ast.expr | None] | None:
    """Return the container NODE changes in place and its new value, when the source spells it out."""
    match node:
        case ast.Call(func=ast.Attribute(value=ast.Name() as name, attr="append"), args=[item]):
            return name, ast.BinOp(name, ast.Add(), ast.List([item]))
        case ast.Call(func=ast.Attribute(value=ast.Name() as name, attr="extend"), args=[items]):
            return name, ast.BinOp(name, ast.Add(), items)
        case ast.Call(func=ast.Attribute(value=container, attr=method)) if method in _MUTATORS:
            return container, None
        case ast.Subscript(value=container, ctx=ast.Store() | ast.Del()):
            return container, None
    return None


def _root(container: ast.expr) -> ast.expr:
    while isinstance(container, (ast.Subscript, ast.Attribute)):
        container = container.value
    return container


def _declarations(nodes: list[ast.AST]) -> Iterator[tuple[str, ast.expr | None]]:
    """Pair each name NODES bind with its value, when the source spells it out."""
    assigned = dict(pair for node in nodes for pair in _assignments(node))
    for node in nodes:
        name = binding_name(node) or _declared_name(node)
        if name is not None:
            yield name, assigned.get(node)


def _changes(nodes: list[ast.AST]) -> Iterator[tuple[str, ast.expr | None]]:
    """Pair each name whose container NODES change in place with its new value."""
    for container, value in filter(None, map(_changed, nodes)):
        root = _root(container)
        if isinstance(root, ast.Name):
            yield root.id, value


class DataScope:
    """Resolve expressions in one lexical scope of a file, whose scopes are read together."""

    def __init__(self, node: ast.AST, parent: DataScope | None = None) -> None:
        self._node, self._parent = node, parent
        self._bindings: dict[str, list[tuple[DataScope, ast.expr | None]]] = defaultdict(list)
        self._resolving: dict[str, _Values] = {}
        self._recursive: set[str] = set()
        nodes = list(_own_nodes(node))
        self._bind(nodes)
        self._nested: dict[ast.AST, DataScope] = {
            child: DataScope(child, self) for child in nodes if isinstance(child, _SCOPES)
        }

    def nested(self, node: ast.AST) -> DataScope:
        """Return the scope NODE opens, or this one."""
        return self._nested.get(node, self)

    def programs(self, command: ast.expr | None) -> list[str | None]:
        """Return each program that COMMAND, a string or an argument list, may start.

        None stands for a program the source does not spell out.
        """
        heads = _union(
            _element(value, 0) if isinstance(value, _Items) else frozenset((value,))
            for value in self._values(command)
        )
        programs = {head if isinstance(head, str) else None for head in heads - {None} or _COMPUTED}
        return sorted(programs, key=str)

    def strings(self, node: ast.expr | None) -> frozenset[str | None]:
        """Return each string NODE may hold, with None for a value the source does not spell out."""
        return frozenset(value if isinstance(value, str) else None for value in self._values(node))

    def _bind(self, nodes: list[ast.AST]) -> None:
        declared = (node.names for node in nodes if isinstance(node, (ast.Global, ast.Nonlocal)))
        outer = set(chain.from_iterable(declared))
        for name, value in _declarations(nodes):
            self._append(self._holder(name) if name in outer else self, name, value)
        for name, value in _changes(nodes):
            self._append(self._holder(name), name, value)

    def _append(self, holder: DataScope | None, name: str, value: ast.expr | None) -> None:
        if holder is not None:
            holder._bindings[name].append((self, value))

    def _holder(self, name: str) -> DataScope | None:
        """Return the scope whose binding a use of NAME here reads."""
        scope: DataScope | None = self
        while scope is not None:
            visible = scope is self or not isinstance(scope._node, ast.ClassDef)
            if visible and name in scope._bindings:
                break
            scope = scope._parent
        return scope

    def _values(self, node: ast.expr | None) -> _Values:
        """Return every value NODE may hold, with '_COMPUTED' for one the source does not spell out."""
        match node:
            case ast.Constant(value=value):
                return frozenset((value,))
            case ast.Name(id=name):
                holder = self._holder(name)
                return _COMPUTED if holder is None else holder._named(name)
            case ast.List() | ast.Tuple() | ast.Set():
                return self._sequence(node.elts)
            case ast.Dict():
                return frozenset((_Table(tuple(self._entries(node))),))
        return self._derived(node)

    def _named(self, name: str) -> _Values:
        """Join the bindings of NAME; one that reads NAME itself sees what the others give it."""
        if name in self._resolving:
            self._recursive.add(name)
            return self._resolving[name]
        self._resolving[name] = frozenset()
        found = self._bound(name)
        if name in self._recursive:
            self._resolving[name] = found
            found |= self._bound(name)
        del self._resolving[name]
        return found

    def _bound(self, name: str) -> _Values:
        return _union(scope._values(value) for scope, value in self._bindings[name])

    def _sequence(self, elements: list[ast.expr]) -> _Values:
        wholes: _Values = frozenset((_Items(),))
        for element in elements:
            if isinstance(element, ast.Starred):
                parts = self._values(element.value)
            else:
                parts = frozenset((_Items((self._values(element),)),))
            wholes = _concatenated(wholes, parts)
        return wholes

    def _entries(self, node: ast.Dict) -> Iterator[tuple[_Values, _Values]]:
        for key, value in zip(node.keys, node.values, strict=True):
            if key is None:
                for table in self._values(value):
                    yield from (table.entries if isinstance(table, _Table) else ((_COMPUTED, _COMPUTED),))
            else:
                yield self._values(key), self._values(value)

    def _derived(self, node: ast.expr | None) -> _Values:
        match node:
            case ast.Subscript(slice=ast.Slice()):
                return _COMPUTED
            case ast.Subscript(value=container, slice=key):
                return self._select(container, key)
            case ast.BinOp(left=left, op=ast.Add(), right=right):
                return _concatenated(self._values(left), self._values(right))
            case ast.Call(func=ast.Attribute(value=table, attr=name), args=[key, *rest]) if name == DICT_GET:
                return self._select(table, key, *rest)
            case ast.Call(func=ast.Attribute(value=table, attr=method)):
                return self._read(table, method)
        return _COMPUTED

    def _select(self, container: ast.expr, key: ast.expr, *defaults: ast.expr) -> _Values:
        keys = self._values(key)
        found = _union(_selected(value, keys) for value in self._values(container))
        return found.union(*map(self._values, defaults))

    def _read(self, table: ast.expr, method: str) -> _Values:
        read = _TABLE_READS.get(method)
        if read is None:
            return _COMPUTED
        return frozenset(
            _Items(tuple(map(read, value.entries))) if isinstance(value, _Table) else _Computed()
            for value in self._values(table)
        )
