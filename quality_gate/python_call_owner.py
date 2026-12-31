"""Resolve Python call sites and report ownership evidence for configured callables."""
from __future__ import annotations

import ast
import builtins
from collections import defaultdict, deque
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass, field
from importlib import import_module
from pathlib import Path
from typing import Literal

from .call_owner import CallEvidence
from .graph_evidence import SourceReadError
from .policy import GateError
from .python_graph import PythonImports, callee_parts
from .python_syntax import NAMESPACE_DICT, assignment_names, read_python

__all__ = ("measure_call_owner",)


class _UnknownType:
    """Sentinel representing an unresolved or non-target lexical binding."""


_UNKNOWN = _UnknownType()
_BUILTINS_MOD = builtins.__name__
_IMPORT_CALLERS = frozenset({
    f"{import_module.__module__}.{import_module.__name__}",
    f"{_BUILTINS_MOD}.{__import__.__name__}",
    __import__.__name__,
})
_ATTR_LOOKUPS = frozenset({getattr.__name__, f"{_BUILTINS_MOD}.{getattr.__name__}"})
_GLOBALS_LOOKUPS = frozenset({globals.__name__, f"{_BUILTINS_MOD}.{globals.__name__}"})
_LOCALS_LOOKUPS = frozenset({locals.__name__, f"{_BUILTINS_MOD}.{locals.__name__}"})
_VARS_LOOKUPS = frozenset({vars.__name__, f"{_BUILTINS_MOD}.{vars.__name__}"})
_BUILTIN_LOOKUPS = (
    _ATTR_LOOKUPS | _GLOBALS_LOOKUPS | _LOCALS_LOOKUPS | _VARS_LOOKUPS | frozenset({__import__.__name__})
)
_SYS_MODULES = "sys.modules"


@dataclass(frozen=True)
class _DynamicRef:
    prefix: str
    reason: str
    attrs: tuple[str, ...] = ()
    exact: bool = False

    def append(self, tail: tuple[str, ...]) -> _DynamicRef:
        if not tail:
            return self
        if self.exact:
            return _DynamicRef(f"{self.prefix}.{'.'.join(tail)}", self.reason, (), exact=True)
        return _DynamicRef(self.prefix, self.reason, (*self.attrs, *tail), exact=False)

    def as_wildcard(self) -> _DynamicRef:
        return _DynamicRef(self.prefix, self.reason, self.attrs, exact=False)


@dataclass(frozen=True)
class _Cycle:
    name: str


@dataclass(frozen=True)
class _Namespace:
    base: _Binding | None = None
    module_scope: bool = False


type _Atom = str | _DynamicRef | _Cycle | _UnknownType | _Namespace


@dataclass(frozen=True)
class _Ambiguous:
    items: frozenset[_Atom]
    reason: str


type _Binding = _Atom | _Ambiguous
type _ScopeMap = dict[str, _Binding]
type _TryLike = ast.Try | ast.TryStar
type _LoopLike = ast.For | ast.AsyncFor | ast.While
type _FuncLike = ast.FunctionDef | ast.AsyncFunctionDef


def _resolve_relative_module(
    package: tuple[str, ...], level: int, module: str | None,
) -> str | None:
    if level == 0:
        return module
    drop = level - 1
    if drop > len(package):
        return None
    base = package[:len(package) - drop]
    if module:
        return ".".join((*base, *module.split(".")))
    return ".".join(base) if base else None


def _atoms(value: _Binding) -> Iterable[_Atom]:
    return value.items if isinstance(value, _Ambiguous) else (value,)


def _join(values: Iterable[_Binding], reason: str) -> _Binding:
    atoms = frozenset(atom for value in values for atom in _atoms(value))
    if not atoms:
        return _UNKNOWN
    if len(atoms) == 1:
        return next(iter(atoms))
    return _Ambiguous(atoms, reason)


def _map_binding(value: _Binding, transform: Callable[[_Atom], _Binding]) -> _Binding:
    if isinstance(value, _Ambiguous):
        return _join((transform(atom) for atom in value.items), value.reason)
    return transform(value)


def _remember(history: _ScopeMap, name: str, value: _Binding) -> None:
    if name in history:
        value = _join((history[name], value), f"multiple bindings for {name}")
    history[name] = value


class _Scope(dict[str, _Binding]):
    def __init__(self, history: _ScopeMap, routes: dict[str, _ScopeMap]) -> None:
        super().__init__()
        self.history = history
        self.routes = routes
        self.try_histories: list[_ScopeMap] = []
        self.possible_writes: _ScopeMap = {}
        self.comprehension_parent: _Scope | None = None

    def delete(self, node: ast.Delete) -> None:
        for target in node.targets:
            for name in assignment_names(target):
                self.pop(name, None)

    def bind_expression(self, name: str, binding: _Binding) -> None:
        self[name] = binding
        parent = self.comprehension_parent
        while parent is not None:
            if name in parent:
                binding = _join((parent[name], binding), "conditional comprehension binding")
            parent[name] = binding
            parent = parent.comprehension_parent

    def copy(self) -> _Scope:
        branch = _Scope(self.history, self.routes)
        branch.try_histories = self.try_histories
        branch.possible_writes = self.possible_writes
        branch.update(self)
        return branch

    def __setitem__(self, name: str, value: _Binding) -> None:
        super().__setitem__(name, value)
        _remember(self.routes.get(name, self.history), name, value)
        for history in self.try_histories:
            _remember(history, name, value)


@dataclass
class _Histories:
    module: _ScopeMap = field(default_factory=dict)
    globals_written: _ScopeMap = field(default_factory=dict)
    closures: dict[ast.AST, _ScopeMap] = field(default_factory=dict)
    nonlocals_written: dict[ast.AST, _ScopeMap] = field(default_factory=dict)


def _adds_bindings(entry: _Scope, out: _Scope) -> bool:
    return any(
        set(_atoms(value)).difference(_atoms(entry.get(name, _UNKNOWN))) for name, value in out.items()
    )


def _merge_scopes(
    base: _Scope,
    branches: list[_Scope],
    reason: str,
) -> _Scope:
    names = set(base).union(*branches)
    merged = base.copy()
    for name in names:
        if all(branch.get(name) == base.get(name) for branch in branches):
            continue
        merged[name] = _join((branch.get(name, _UNKNOWN) for branch in branches), reason)
    return merged


def _constant_str(node: ast.expr) -> str | None:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    return None


def _record_import(node: ast.Import, env: _ScopeMap) -> None:
    for alias in node.names:
        local = _alias_name(alias)
        resolved = alias.name if alias.asname else local
        env[local] = resolved


def _record_import_from(
    node: ast.ImportFrom,
    package: tuple[str, ...],
    env: _ScopeMap,
    resolver: _ExportResolver,
) -> list[tuple[str, str]]:
    module = _resolve_relative_module(package, node.level, node.module)
    wildcards: list[tuple[str, str]] = []
    for alias in node.names:
        if alias.name == "*":
            wildcards.extend(resolver.wildcard_matches(module))
            continue
        local = alias.asname or alias.name
        env[local] = _UNKNOWN if module is None else f"{module}.{alias.name}"
    return wildcards


def _parallel_items(left: list[ast.expr], right: list[ast.expr]) -> bool:
    return len(left) == len(right) and not any(isinstance(item, ast.Starred) for item in (*left, *right))


def _assignment_pairs(lhs: ast.expr, rhs: ast.expr) -> Iterable[tuple[ast.expr, ast.expr]]:
    if isinstance(lhs, (ast.Tuple, ast.List)) and isinstance(rhs, (ast.Tuple, ast.List)):
        if _parallel_items(lhs.elts, rhs.elts):
            for left, right in zip(lhs.elts, rhs.elts, strict=True):
                yield from _assignment_pairs(left, right)
            return
    yield lhs, rhs


class _ExportResolver:
    """Resolve unambiguous project re-export chains with cycle detection."""

    def __init__(
        self,
        module_exports: dict[str, dict[str, _Binding]],
        targets: frozenset[str],
    ) -> None:
        self.module_exports = module_exports
        self.targets = targets
        self.canonical_to_targets: dict[str, list[str]] = defaultdict(list)
        self.ambiguous_targets: dict[str, str] = {}
        owners: dict[str, set[str]] = defaultdict(set)
        names = set(targets)
        self._index_targets(owners, names)
        self._index_exports(owners, names)
        self.all_target_names = frozenset(names)
        self.owner_targets = {owner: tuple(sorted(items)) for owner, items in owners.items()}

    def _index_targets(self, owners: dict[str, set[str]], names: set[str]) -> None:
        for target in sorted(self.targets):
            owners[target.rpartition(".")[0]].add(target)
            resolved = self.canonical(target)
            if isinstance(resolved, str):
                self.canonical_to_targets[resolved].append(target)
                names.add(resolved)
                owners[resolved.rpartition(".")[0]].add(target)
            elif isinstance(resolved, _Cycle):
                self.ambiguous_targets[target] = f"unresolved re-export cycle involving {target}"
                self.canonical_to_targets[resolved.name].append(target)
            elif isinstance(resolved, _Ambiguous):
                self.ambiguous_targets[target] = resolved.reason

    def _index_exports(self, owners: dict[str, set[str]], names: set[str]) -> None:
        for module, exports in self.module_exports.items():
            for attr, binding in exports.items():
                if isinstance(binding, (str, _Ambiguous)):
                    name = f"{module}.{attr}"
                    matches = self._export_targets(name)
                    if matches:
                        owners[module].update(matches)
                        names.add(name)

    def _export_targets(self, name: str) -> set[str]:
        return {
            target for atom in _atoms(self.canonical(name)) if isinstance(atom, str)
            for target in self._targets_for_name(atom)
        }

    def _wildcard_targets(self, module: str) -> list[str]:
        return sorted({
            target for owner, targets in self.owner_targets.items()
            if owner == module or owner.startswith(f"{module}.")
            for target in targets
        })

    def wildcard_matches(self, module: str | None) -> list[tuple[str, str]]:
        if module is None:
            return []
        return [(target, f"wildcard import from {module}") for target in self._wildcard_targets(module)]

    def _module_split(self, name: str) -> tuple[str, str] | None:
        module = name.rpartition(".")[0]
        while module:
            if module in self.module_exports:
                return module, name[len(module) + 1:]
            module = module.rpartition(".")[0]
        return None

    def canonical(self, name: str) -> _Binding:
        return self._follow(name, {})

    def _export(self, name: str) -> tuple[str, str, _Binding]:
        split = self._module_split(name)
        if split is None:
            return name, "", _UNKNOWN
        module, rest = split
        attr, _, suffix = rest.partition(".")
        key = f"{module}.{attr}"
        binding = self.module_exports[module].get(attr, _UNKNOWN)
        if isinstance(binding, _DynamicRef):
            return key, "", binding.append(tuple(suffix.split(".")) if suffix else ())
        return key, suffix, binding

    def _follow_atoms(
        self,
        binding: _Binding,
        suffix: str,
        visited: dict[str, int],
    ) -> _Binding:
        tail = tuple(suffix.split(".")) if suffix else ()

        def follow(atom: _Atom) -> _Binding:
            if isinstance(atom, str):
                next_name = f"{atom}.{suffix}" if suffix else atom
                return self._follow(next_name, visited.copy())
            if isinstance(atom, _DynamicRef):
                return atom.append(tail)
            return atom

        return _map_binding(binding, follow)

    def _follow(self, name: str, visited: dict[str, int]) -> _Binding:
        previous = None
        while name != previous:
            key, suffix, target = self._export(name)
            if len(name) >= visited.get(key, len(name) + 1):
                return _Cycle(name)
            visited[key] = len(name)
            if not isinstance(target, str):
                return self._follow_binding(name, target, suffix, visited)
            previous = name
            name = f"{target}.{suffix}" if suffix else target
        return name

    def _follow_binding(
        self, name: str, target: _Binding, suffix: str, visited: dict[str, int],
    ) -> _Binding:
        if isinstance(target, _Ambiguous):
            resolved = self._follow_atoms(target, suffix, visited)
            if name in self.targets and isinstance(resolved, _Ambiguous):
                return _join((name, resolved), resolved.reason)
            return resolved
        return name if isinstance(target, _UnknownType) else target

    def _targets_for_name(self, name: str) -> list[str]:
        matched: list[str] = []
        if name in self.targets:
            matched.append(name)
        for target in self.canonical_to_targets.get(name, ()):
            if target not in matched:
                matched.append(target)
        return matched

    def _targets_under_dynamic(
        self, ref: _DynamicRef, visited: frozenset[str] = frozenset(),
    ) -> list[str]:
        if ref.prefix in visited:
            return []
        if ref.exact:
            return self._exact_targets(self.canonical(ref.prefix), visited | {ref.prefix})
        if ref.attrs:
            return self._attribute_targets(ref)
        return list(self.owner_targets.get(ref.prefix, ()))

    def _exact_targets(self, resolved: _Binding, visited: frozenset[str]) -> list[str]:
        matched: list[str] = []
        for atom in _atoms(resolved):
            if isinstance(atom, str):
                matched.extend(self._targets_for_name(atom))
            elif isinstance(atom, _DynamicRef):
                matched.extend(self._targets_under_dynamic(atom, visited))
        return list(dict.fromkeys(matched))

    def _attribute_targets(self, ref: _DynamicRef) -> list[str]:
        suffix = "." + ".".join(ref.attrs)
        prefix = f"{ref.prefix}." if ref.prefix else ""
        matched: list[str] = []
        for candidate in sorted(self.all_target_names):
            if candidate.startswith(prefix) and candidate.endswith(suffix):
                matched.extend(sorted(self._export_targets(candidate)))
        return list(dict.fromkeys(matched))

    def resolve_dotted(self, parts: tuple[str, ...], head: _Binding) -> _Binding:
        if not parts:
            return _UNKNOWN
        return self._follow_atoms(head, ".".join(parts[1:]), {})

    def _ambiguous_for_atom(self, atom: _Atom, reason: str) -> list[tuple[str, str]]:
        if isinstance(atom, _DynamicRef):
            targets = self._targets_under_dynamic(atom)
            reason = atom.reason
        elif isinstance(atom, _Cycle):
            reason = f"unresolved re-export cycle involving {atom.name}"
            targets = self._targets_for_name(atom.name)
        elif isinstance(atom, str):
            targets = self._targets_for_name(atom)
        else:
            return []
        return [(target, reason) for target in targets]

    def _ambiguous_matches(self, binding: _Ambiguous) -> list[tuple[str, str]]:
        matches: dict[str, str] = {}
        for atom in sorted(binding.items, key=repr):
            for target, reason in self._ambiguous_for_atom(atom, binding.reason):
                matches.setdefault(target, reason)
        return list(matches.items())

    def matching_targets(self, binding: _Binding) -> tuple[list[str], list[tuple[str, str]]]:
        if isinstance(binding, _Ambiguous):
            return [], self._ambiguous_matches(binding)
        if not isinstance(binding, str):
            return [], self._ambiguous_for_atom(binding, "")
        resolved: list[str] = []
        ambiguous: list[tuple[str, str]] = []
        for target in self._targets_for_name(binding):
            if target in self.ambiguous_targets:
                ambiguous.append((target, self.ambiguous_targets[target]))
            else:
                resolved.append(target)
        return resolved, ambiguous


def _is_default(case: ast.match_case) -> bool:
    return isinstance(case.pattern, ast.MatchAs) and case.pattern.pattern is None and case.guard is None


def _pattern_names(pattern: ast.pattern) -> Iterable[str]:
    for item in ast.walk(pattern):
        if isinstance(item, (ast.MatchAs, ast.MatchStar)) and item.name is not None:
            yield item.name
        if isinstance(item, ast.MatchMapping) and item.rest is not None:
            yield item.rest


def _param_names(args: ast.arguments) -> list[str]:
    names = [arg.arg for arg in (*args.posonlyargs, *args.args, *args.kwonlyargs)]
    if args.vararg is not None:
        names.append(args.vararg.arg)
    if args.kwarg is not None:
        names.append(args.kwarg.arg)
    return names


def _lexical_nodes(body: Sequence[ast.stmt]) -> Iterable[ast.AST]:
    pending: list[ast.AST] = list(body)
    while pending:
        node = pending.pop()
        yield node
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)):
            continue
        if isinstance(node, ast.comprehension):
            pending.extend(node.ifs)
            pending.append(node.iter)
        else:
            pending.extend(ast.iter_child_nodes(node))


def _alias_name(node: ast.alias) -> str:
    return node.asname or node.name.partition(".")[0]


def _local_names(node: ast.AST) -> Iterable[str]:
    match node:
        case ast.Name(ctx=ast.Store() | ast.Del()):
            yield node.id
        case ast.FunctionDef() | ast.AsyncFunctionDef() | ast.ClassDef():
            yield node.name
        case ast.alias():
            yield _alias_name(node)
        case ast.ExceptHandler(name=str(name)):
            yield name
        case ast.match_case():
            yield from _pattern_names(node.pattern)


def _scope_names(body: Sequence[ast.stmt]) -> tuple[set[str], set[str], set[str]]:
    local: set[str] = set()
    declared: set[str] = set()
    nonlocal_names: set[str] = set()
    for node in _lexical_nodes(body):
        if isinstance(node, ast.Global):
            declared.update(node.names)
        elif isinstance(node, ast.Nonlocal):
            nonlocal_names.update(node.names)
        else:
            local.update(_local_names(node))
    return local - declared - nonlocal_names, declared, nonlocal_names


def _dynamic_from_getattr(base: _Binding, attr: str | None) -> _Binding:
    def map_atom(atom: _Atom) -> _Atom:
        if isinstance(atom, str):
            if attr is not None:
                name = f"{atom}.{attr}"
                return _DynamicRef(name, f"dynamic lookup {name}", (), exact=True)
            return _DynamicRef(atom, f"dynamic attribute lookup on {atom}", (), exact=False)
        if isinstance(atom, _DynamicRef):
            return atom.append((attr,)) if attr is not None else atom.as_wildcard()
        return atom

    return _map_binding(base, map_atom)


def _dynamic_from_namespace(found: _Binding, key: str) -> _Binding:
    def lookup(atom: _Atom) -> _Atom:
        if isinstance(atom, str):
            return _DynamicRef(atom, f"dynamic namespace lookup for {key}", exact=True)
        return atom

    return _map_binding(found, lookup)


class _FileScanner:
    """Walk one Python AST with lexical scoping to collect ownership evidence."""

    def __init__(
        self,
        path: str,
        module_name: str | None,
        package: tuple[str, ...],
        resolver: _ExportResolver,
        histories: _Histories | None = None,
    ) -> None:
        self.path = path
        self.module_name = module_name
        self.package = package
        self.resolver = resolver
        self.histories = histories or _Histories()
        self.collecting = histories is None
        self.pending: deque[tuple[_FuncLike | ast.Lambda, list[str], dict[str, ast.AST]]] = deque()
        self.queued: set[ast.AST] = set()
        self.cells: dict[str, ast.AST] = {}
        self.module_globals: _ScopeMap = {}
        self.evidence: list[CallEvidence] = []
        self.replaying_loop = False
        self._seen: set[tuple[str, str, int, str, str, str]] = set()
        self._enclosing: list[str] = []

    def _scope_name(self) -> str:
        return ".".join(self._enclosing) if self._enclosing else "<module>"

    def _emit(
        self, target: str, line: int, status: Literal["resolved", "ambiguous"], detail: str = "",
    ) -> None:
        enclosing = self._scope_name()
        key = (target, self.path, line, enclosing, status, detail)
        if key in self._seen:
            return
        self._seen.add(key)
        self.evidence.append(CallEvidence(
            target=target, path=self.path, line=line, enclosing=enclosing, status=status, detail=detail,
        ))

    def _record_binding_call(self, binding: _Binding, line: int) -> None:
        resolved, ambiguous = self.resolver.matching_targets(binding)
        for target in resolved:
            self._emit(target, line, "resolved")
        for target, reason in ambiguous:
            self._emit(target, line, "ambiguous", reason)

    def _lookup_name(self, name: str, env: _Scope) -> _Binding:
        if name in env:
            if name in env.possible_writes:
                return _join((env[name], env.possible_writes[name]), "possible deferred write")
            return env[name]
        if name in self.module_globals:
            return self.module_globals[name]
        return self.histories.globals_written.get(name, name if name in _BUILTIN_LOOKUPS else _UNKNOWN)

    def _eval_expr_binding(self, node: ast.expr, env: _Scope) -> _Binding:
        if isinstance(node, ast.IfExp):
            left = self._eval_expr_binding(node.body, env)
            right = self._eval_expr_binding(node.orelse, env)
            return _join((left, right), "conditional expression")
        if isinstance(node, (ast.Name, ast.Attribute)):
            return self._reference(node, env)
        if isinstance(node, ast.Call):
            return self._eval_call_binding(node, env)
        if isinstance(node, ast.Subscript):
            return self._lookup_key(node.value, node.slice, env)
        if isinstance(node, ast.NamedExpr):
            return self._eval_expr_binding(node.value, env)
        return _UNKNOWN

    def _reference(self, node: ast.Name | ast.Attribute, env: _Scope) -> _Binding:
        if isinstance(node, ast.Attribute) and node.attr == NAMESPACE_DICT:
            return _Namespace(self._eval_expr_binding(node.value, env))
        parts = callee_parts(node)
        if parts:
            return self.resolver.resolve_dotted(parts, self._lookup_name(parts[0], env))
        assert isinstance(node, ast.Attribute)
        owner = self._eval_expr_binding(node.value, env)
        return self.resolver.resolve_dotted(("_", node.attr), owner)

    def _eval_call_binding(self, node: ast.Call, env: _Scope) -> _Binding:
        if isinstance(node.func, ast.Attribute) and node.func.attr == "get" and node.args:
            return self._lookup_key(node.func.value, node.args[0], env)
        callee = self._eval_expr_binding(node.func, env)

        return _map_binding(callee, lambda atom: self._invoke(atom, node.args, env))

    def _invoke(self, atom: _Atom, args: list[ast.expr], env: _Scope) -> _Binding:
        if not isinstance(atom, str):
            return _UNKNOWN
        if atom in _IMPORT_CALLERS and args:
            return _constant_str(args[0]) or _DynamicRef("", "dynamic module import")
        return self._builtin_lookup(atom, args, env)

    def _builtin_lookup(self, name: str, args: list[ast.expr], env: _Scope) -> _Binding:
        if name in _ATTR_LOOKUPS and len(args) >= 2:
            return _dynamic_from_getattr(self._eval_expr_binding(args[0], env), _constant_str(args[1]))
        if name in _VARS_LOOKUPS and args:
            return _Namespace(self._eval_expr_binding(args[0], env))
        if name in _GLOBALS_LOOKUPS | _LOCALS_LOOKUPS | _VARS_LOOKUPS:
            return _Namespace(module_scope=name in _GLOBALS_LOOKUPS)
        return _UNKNOWN

    def _lookup_key(self, owner: ast.expr, index: ast.expr, env: _Scope) -> _Binding:
        key = _constant_str(index)
        container = self._eval_expr_binding(owner, env)

        def lookup(atom: _Atom) -> _Binding:
            if atom == _SYS_MODULES:
                if key is None:
                    return _DynamicRef("", "dynamic sys.modules key")
                return _DynamicRef(key, f"dynamic lookup sys.modules[{key!r}]", exact=True)
            if not isinstance(atom, _Namespace):
                return _UNKNOWN
            if atom.base is not None:
                return _dynamic_from_getattr(atom.base, key)
            return self._namespace_key(atom, key, env)

        return _map_binding(container, lookup)

    def _namespace_key(self, atom: _Namespace, key: str | None, env: _Scope) -> _Binding:
        namespace = self.module_globals if atom.module_scope else env
        if key is None:
            return _join(
                (_dynamic_from_namespace(value, name) for name, value in namespace.items()),
                "dynamic namespace key",
            )
        found = namespace.get(key, _UNKNOWN) if atom.module_scope else self._lookup_name(key, env)
        return _dynamic_from_namespace(found, key)

    def _emit_dynamic(self, binding: _Binding, line: int) -> None:
        if isinstance(binding, (_DynamicRef, _Ambiguous)):
            _, ambiguous = self.resolver.matching_targets(binding)
            for target, reason in ambiguous:
                self._emit(target, line, "ambiguous", reason)

    def _visit_expr(
        self,
        node: ast.expr,
        env: _Scope,
        class_outer: _Scope | None,
    ) -> None:
        match node:
            case ast.Call():
                self._record_binding_call(self._eval_expr_binding(node.func, env), node.lineno)
                self._emit_dynamic(self._eval_call_binding(node, env), node.lineno)
                self._visit_children(node, env, class_outer)
            case ast.Subscript():
                self._emit_dynamic(self._lookup_key(node.value, node.slice, env), node.lineno)
                self._visit_children(node, env, class_outer)
            case ast.Lambda():
                self._visit_defaults(node.args, env, class_outer)
                self._defer(node)
            case ast.ListComp() | ast.SetComp() | ast.DictComp() | ast.GeneratorExp():
                self._visit_comprehension(node, env, class_outer)
            case ast.NamedExpr():
                self._visit_expr(node.value, env, class_outer)
                env.bind_expression(node.target.id, self._eval_expr_binding(node.value, env))
            case _:
                self._visit_children(node, env, class_outer)

    def _visit_children(self, node: ast.AST, env: _Scope, class_outer: _Scope | None) -> None:
        for child in ast.iter_child_nodes(node):
            if isinstance(child, ast.expr):
                self._visit_expr(child, env, class_outer)
            elif isinstance(child, ast.keyword):
                self._visit_expr(child.value, env, class_outer)

    def _bind_generator(self, generator: ast.comprehension, inner: _Scope) -> None:
        for name in assignment_names(generator.target):
            inner[name] = _UNKNOWN
            self.cells[name] = generator
            if self.collecting:
                self.histories.closures[generator] = inner.history
        for condition in generator.ifs:
            self._visit_expr(condition, inner, None)

    def _visit_comprehension(
        self,
        node: ast.ListComp | ast.SetComp | ast.DictComp | ast.GeneratorExp,
        env: _Scope,
        class_outer: _Scope | None,
    ) -> None:
        inner = _Scope({}, {})
        inner.comprehension_parent = env
        inner.update(self._nested_outer(env, class_outer))
        outer_cells = self.cells
        self.cells = outer_cells.copy()
        first, *rest = node.generators
        self._visit_expr(first.iter, env, class_outer)
        self._bind_generator(first, inner)
        for generator in rest:
            self._visit_expr(generator.iter, inner, None)
            self._bind_generator(generator, inner)
        elements = [node.key, node.value] if isinstance(node, ast.DictComp) else [node.elt]
        for element in elements:
            self._visit_expr(element, inner, None)
        self.cells = outer_cells

    def _visit_decorator(
        self,
        decorator: ast.expr,
        env: _Scope,
        class_outer: _Scope | None,
    ) -> None:
        if isinstance(decorator, ast.Call):
            self._visit_expr(decorator, env, class_outer)
            return
        binding = self._eval_expr_binding(decorator, env)
        self._record_binding_call(binding, decorator.lineno)
        self._visit_expr(decorator, env, class_outer)

    def _nested_outer(self, env: _Scope, class_outer: _Scope | None) -> _Scope:
        if env is self.module_globals:
            return _Scope({}, {})
        return class_outer if class_outer is not None else env

    def _defer(self, node: _FuncLike | ast.Lambda) -> None:
        if node not in self.queued:
            self.queued.add(node)
            self.pending.append((node, self._enclosing.copy(), self.cells))

    def _routes(self, declared_globals: set[str], nonlocals: set[str]) -> dict[str, _ScopeMap]:
        if not self.collecting:
            return {}
        routes = {name: self.histories.globals_written for name in declared_globals}
        for name in nonlocals:
            if name in self.cells:
                routes[name] = self.histories.nonlocals_written.setdefault(self.cells[name], {})
        return routes

    def _function_scope(self, node: _FuncLike | ast.Lambda) -> _Scope:
        local_names, declared_globals, nonlocals = (
            _scope_names(node.body) if not isinstance(node, ast.Lambda) else (set(), set(), set())
        )
        history = self.histories.closures.setdefault(node, {}) if self.collecting else {}
        inner = _Scope(history, self._routes(declared_globals, nonlocals))
        self.cells = self.cells.copy()
        for name in declared_globals:
            self.cells.pop(name, None)
        inner.update({
            name: self.histories.closures[owner].get(name, _UNKNOWN)
            for name, owner in self.cells.items()
        })
        history.update(dict.fromkeys(_param_names(node.args), _UNKNOWN))
        local_names.update(self.histories.closures[node])
        inner.update(dict.fromkeys(local_names, _UNKNOWN))
        inner.possible_writes = self.histories.nonlocals_written.get(node, {})
        for name in local_names:
            self.cells[name] = node
        return inner

    def _scan_deferred(self) -> None:
        self.module_globals = self.histories.module
        while self.pending:
            node, self._enclosing, self.cells = self.pending.popleft()
            inner = self._function_scope(node)
            if isinstance(node, ast.Lambda):
                self._visit_expr(node.body, inner, None)
            else:
                self._enclosing.append(node.name)
                self._visit_body(node.body, inner, class_outer=None)

    def _visit_function(
        self,
        node: _FuncLike,
        env: _Scope,
        class_outer: _Scope | None,
    ) -> None:
        for decorator in node.decorator_list:
            self._visit_decorator(decorator, env, class_outer)
        self._visit_defaults(node.args, env, class_outer)
        self._visit_annotations(node, env, class_outer)
        self._defer(node)
        self._bind_definition(node, env)

    def _visit_defaults(self, args: ast.arguments, env: _Scope, class_outer: _Scope | None) -> None:
        for default in (*args.defaults, *args.kw_defaults):
            if default is not None:
                self._visit_expr(default, env, class_outer)

    def _visit_annotations(self, node: _FuncLike, env: _Scope, class_outer: _Scope | None) -> None:
        for arg in (
            *node.args.posonlyargs, *node.args.args, *node.args.kwonlyargs,
            *([node.args.vararg] if node.args.vararg else []),
            *([node.args.kwarg] if node.args.kwarg else []),
        ):
            if arg.annotation is not None:
                self._visit_expr(arg.annotation, env, class_outer)
        if node.returns is not None:
            self._visit_expr(node.returns, env, class_outer)

    def _bind_definition(self, node: _FuncLike | ast.ClassDef, env: _Scope) -> None:
        if not self._enclosing and self.module_name is not None:
            env[node.name] = f"{self.module_name}.{node.name}"
        else:
            env[node.name] = _UNKNOWN

    def _visit_class(
        self,
        node: ast.ClassDef,
        env: _Scope,
        class_outer: _Scope | None,
    ) -> None:
        for decorator in node.decorator_list:
            self._visit_decorator(decorator, env, class_outer)
        for base in node.bases:
            self._visit_expr(base, env, class_outer)
        for keyword in node.keywords:
            self._visit_expr(keyword.value, env, class_outer)
        outer = self._nested_outer(env, class_outer)
        self._enclosing.append(node.name)
        _, declared_globals, nonlocals = _scope_names(node.body)
        inner = _Scope({}, self._routes(declared_globals, nonlocals))
        inner.update(outer)
        for name in declared_globals:
            inner.pop(name, None)
        self._visit_body(node.body, inner, class_outer=outer)
        self._enclosing.pop()
        self._bind_definition(node, env)

    def _loop_header(self, node: _LoopLike, env: _Scope, class_outer: _Scope | None) -> None:
        if isinstance(node, ast.While):
            self._visit_expr(node.test, env, class_outer)
        else:
            for name in assignment_names(node.target):
                env[name] = _UNKNOWN

    def _visit_loop(
        self,
        node: _LoopLike,
        env: _Scope,
        class_outer: _Scope | None,
    ) -> _Scope:
        if not isinstance(node, ast.While):
            self._visit_expr(node.iter, env, class_outer)
        entry = env.copy()
        self._loop_header(node, entry, class_outer)
        out = self._visit_body(node.body, entry.copy(), class_outer=class_outer)
        if not self.replaying_loop and _adds_bindings(entry, out):
            repeated = _merge_scopes(entry, [entry, out], "loop back edge")
            self._loop_header(node, repeated, class_outer)
            self.replaying_loop = True
            out = self._visit_body(node.body, repeated, class_outer=class_outer)
            self.replaying_loop = False
        exit_env = _merge_scopes(env, [env, out], "conditional loop binding")
        if node.orelse:
            otherwise = self._visit_body(node.orelse, exit_env, class_outer=class_outer)
            return _merge_scopes(env, [out, otherwise], "conditional loop binding")
        return exit_env

    def _visit_try(
        self,
        node: _TryLike,
        env: _Scope,
        class_outer: _Scope | None,
    ) -> _Scope:
        writes = dict(env)
        env.try_histories.append(writes)
        try_out = self._visit_body(node.body, env.copy(), class_outer=class_outer)
        env.try_histories.pop()
        interrupted = env.copy()
        interrupted.update(writes)
        else_out = self._visit_body(node.orelse, try_out, class_outer=class_outer)
        branches = [else_out]
        for handler in node.handlers:
            h_env = interrupted.copy()
            if handler.type is not None:
                self._visit_expr(handler.type, h_env, class_outer)
            if handler.name is not None:
                h_env[handler.name] = _UNKNOWN
            branches.append(self._visit_body(handler.body, h_env, class_outer=class_outer))
        if node.finalbody:
            branches.append(interrupted)
        merged = _merge_scopes(env, branches, "conditional try/except binding")
        return self._visit_body(node.finalbody, merged, class_outer=class_outer)

    def _visit_body(
        self,
        body: list[ast.stmt],
        env: _Scope,
        *,
        class_outer: _Scope | None,
    ) -> _Scope:
        current = env
        for statement in body:
            if not self._enclosing:
                self.module_globals = current
            current = self._visit_stmt(statement, current, class_outer)
        return current

    def _visit_stmt(self, node: ast.stmt, env: _Scope, class_outer: _Scope | None) -> _Scope:
        match node:
            case ast.Try() | ast.TryStar():
                return self._visit_try(node, env, class_outer)
            case ast.For() | ast.AsyncFor() | ast.While():
                return self._visit_loop(node, env, class_outer)
            case ast.With() | ast.AsyncWith():
                return self._visit_with(node, env, class_outer)
            case ast.If():
                self._visit_expr(node.test, env, class_outer)
                then_out = self._visit_body(node.body, env.copy(), class_outer=class_outer)
                else_out = self._visit_body(node.orelse, env.copy(), class_outer=class_outer)
                return _merge_scopes(env, [then_out, else_out], "conditional binding")
            case ast.Match():
                return self._visit_match(node, env, class_outer)
        self._visit_simple(node, env, class_outer)
        return env

    def _visit_with(
        self, node: ast.With | ast.AsyncWith, env: _Scope, class_outer: _Scope | None,
    ) -> _Scope:
        for item in node.items:
            self._visit_expr(item.context_expr, env, class_outer)
            if item.optional_vars is not None:
                for name in assignment_names(item.optional_vars):
                    env[name] = _UNKNOWN
        return self._visit_body(node.body, env, class_outer=class_outer)

    def _visit_match(self, node: ast.Match, env: _Scope, class_outer: _Scope | None) -> _Scope:
        self._visit_expr(node.subject, env, class_outer)
        branches = []
        if not any(_is_default(case) for case in node.cases):
            branches.append(env.copy())
        for case in node.cases:
            case_env = env.copy()
            for name in _pattern_names(case.pattern):
                case_env[name] = _UNKNOWN
            if case.guard is not None:
                self._visit_expr(case.guard, case_env, class_outer)
            branches.append(self._visit_body(case.body, case_env, class_outer=class_outer))
        return _merge_scopes(env, branches, "conditional match binding")

    def _visit_simple(self, node: ast.stmt, env: _Scope, class_outer: _Scope | None) -> None:
        match node:
            case ast.Import():
                _record_import(node, env)
            case ast.ImportFrom():
                for target, reason in _record_import_from(node, self.package, env, self.resolver):
                    self._emit(target, node.lineno, "ambiguous", reason)
            case ast.FunctionDef() | ast.AsyncFunctionDef():
                self._visit_function(node, env, class_outer)
            case ast.ClassDef():
                self._visit_class(node, env, class_outer)
            case _:
                self._visit_effects(node, env, class_outer)

    def _visit_effects(self, node: ast.stmt, env: _Scope, class_outer: _Scope | None) -> None:
        match node:
            case ast.Assign():
                self._visit_assignment(node, env, class_outer)
            case ast.AnnAssign():
                self._visit_annotated(node, env, class_outer)
            case ast.AugAssign():
                self._visit_expr(node.value, env, class_outer)
                for name in assignment_names(node.target):
                    env[name] = _UNKNOWN
            case ast.Delete():
                env.delete(node)
            case _:
                self._visit_children(node, env, class_outer)

    def _visit_assignment(self, node: ast.Assign, env: _Scope, class_outer: _Scope | None) -> None:
        self._visit_expr(node.value, env, class_outer)
        assignments = [
            (left, self._eval_expr_binding(right, env))
            for lhs in node.targets for left, right in _assignment_pairs(lhs, node.value)
        ]
        for lhs, rhs in assignments:
            self._store(lhs, rhs, env, class_outer)

    def _store(self, lhs: ast.expr, rhs: _Binding, env: _Scope, class_outer: _Scope | None) -> None:
        if isinstance(lhs, (ast.Attribute, ast.Subscript)):
            self._visit_expr(lhs, env, class_outer)
        elif isinstance(lhs, ast.Name):
            env[lhs.id] = rhs
        else:
            for name in assignment_names(lhs):
                env[name] = _UNKNOWN

    def _visit_annotated(self, node: ast.AnnAssign, env: _Scope, class_outer: _Scope | None) -> None:
        self._visit_expr(node.annotation, env, class_outer)
        if node.value is not None:
            self._visit_expr(node.value, env, class_outer)
            self._store(node.target, self._eval_expr_binding(node.value, env), env, class_outer)
        elif isinstance(node.target, ast.Name) and node.target.id not in env:
            env[node.target.id] = _UNKNOWN

    def collect(self, tree: ast.Module) -> _Scope:
        history = self.histories
        exports = self._visit_body(tree.body, _Scope(history.module, {}), class_outer=None)
        self._scan_deferred()
        for owner, writes in history.nonlocals_written.items():
            for name, value in writes.items():
                _remember(history.closures[owner], name, value)
        for name, value in history.globals_written.items():
            _remember(history.module, name, value)
            _remember(exports, name, value)
        return exports


@dataclass
class _Source:
    path: str
    tree: ast.Module
    package: tuple[str, ...]
    names: list[str]

    def collect(self, resolver: _ExportResolver, modules: dict[str, _ScopeMap]) -> _Histories:
        first = _FileScanner(self.path, self.names[0], self.package, resolver)
        exports = first.collect(self.tree)
        if self.names[0]:
            modules[self.names[0]] = exports
        for name in self.names[1:]:
            modules[name] = _FileScanner(self.path, name, self.package, resolver).collect(self.tree)
        return first.histories

    def scan(self, resolver: _ExportResolver, history: _Histories) -> list[CallEvidence]:
        scanner = _FileScanner(self.path, self.names[0], self.package, resolver, history)
        live = _Scope({}, {})
        live.possible_writes = history.globals_written
        scanner._visit_body(self.tree.body, live, class_outer=None)
        scanner._scan_deferred()
        return scanner.evidence


def _sources(root: Path, files: list[str], imports: PythonImports) -> Iterable[_Source]:
    identities = imports.identities(files)
    for path in files:
        try:
            tree = read_python(path, root / path).tree
        except SourceReadError as error:
            raise GateError(str(error)) from error
        yield _Source(path, tree, imports.package(Path(path)), sorted(identities.get(path, ())) or [""])


def measure_call_owner(
    root: Path,
    files: list[str],
    import_roots: tuple[str, ...],
    targets: frozenset[str],
) -> list[CallEvidence]:
    """Read Python files and return resolved and ambiguous invocation sites for TARGETS."""
    if not files or not targets:
        return []
    imports = PythonImports.from_repository(root, import_roots)
    modules: dict[str, _ScopeMap] = {}
    collector = _ExportResolver({}, frozenset())
    sources = [
        (source, source.collect(collector, modules)) for source in _sources(root, sorted(files), imports)
    ]
    resolver = _ExportResolver(modules, targets)
    return sorted(row for source, history in sources for row in source.scan(resolver, history))
