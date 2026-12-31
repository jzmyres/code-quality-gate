"""Resolve Python call sites and report ownership evidence for configured callables."""
from __future__ import annotations

import ast
import builtins
from collections import defaultdict
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass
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


class _ModuleScope(dict[str, _Binding]):
    """Keep branch-local state and share the history of module writes across branches."""

    def __init__(self, history: _ScopeMap) -> None:
        super().__init__()
        self.history = history

    def copy(self) -> _ModuleScope:
        branch = _ModuleScope(self.history)
        branch.update(self)
        return branch

    def __setitem__(self, name: str, value: _Binding) -> None:
        super().__setitem__(name, value)
        if name in self.history:
            value = _join((self.history[name], value), f"multiple global bindings for {name}")
        self.history[name] = value


def _merge_scopes(
    base: _ScopeMap,
    branches: list[_ScopeMap],
    reason: str,
) -> _ScopeMap:
    if not branches:
        return base.copy()
    names: set[str] = set(base)
    for branch in branches:
        names.update(branch)
    merged = base.copy()
    for name in names:
        merged[name] = _join((branch.get(name, _UNKNOWN) for branch in branches), reason)
    return merged


def _constant_str(node: ast.expr) -> str | None:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    return None


def _record_import(node: ast.Import, env: _ScopeMap) -> None:
    for alias in node.names:
        local = alias.asname or alias.name.split(".")[0]
        resolved = alias.name if alias.asname else local
        env[local] = resolved


def _record_import_from(
    node: ast.ImportFrom,
    package: tuple[str, ...],
    env: _ScopeMap,
    targets: frozenset[str],
) -> list[tuple[str, str]]:
    module = _resolve_relative_module(package, node.level, node.module)
    wildcards: list[tuple[str, str]] = []
    for alias in node.names:
        if alias.name == "*":
            if module is not None:
                for target in sorted(targets):
                    if target.startswith(f"{module}."):
                        wildcards.append((target, f"wildcard import from {module}"))
            continue
        local = alias.asname or alias.name
        env[local] = _UNKNOWN if module is None else f"{module}.{alias.name}"
    return wildcards


def _assign_targets(
    lhs_items: Sequence[ast.expr],
    rhs: _Binding,
    env: _ScopeMap,
) -> None:
    for lhs in lhs_items:
        if isinstance(lhs, ast.Name):
            env[lhs.id] = rhs
        else:
            for name in assignment_names(lhs):
                env[name] = _UNKNOWN


class _ExportResolver:
    """Resolve unambiguous project re-export chains with cycle detection."""

    def __init__(
        self,
        module_exports: dict[str, dict[str, _Binding]],
        targets: frozenset[str],
    ) -> None:
        self.module_exports = module_exports
        self.targets = targets
        self.module_names = sorted(module_exports, key=len, reverse=True)
        self.all_target_names: frozenset[str] = frozenset(targets)
        self.canonical_to_targets: dict[str, list[str]] = defaultdict(list)
        owner_map: dict[str, set[str]] = defaultdict(set)
        all_target_names: set[str] = set(targets)
        cyclic: set[str] = set()
        ambiguous: dict[str, str] = {}
        for target in sorted(targets):
            owner_map[target.rpartition(".")[0]].add(target)
            resolved = self._follow(target, set())
            if isinstance(resolved, str):
                self.canonical_to_targets[resolved].append(target)
                all_target_names.add(resolved)
                owner_map[resolved.rpartition(".")[0]].add(target)
            elif isinstance(resolved, _Cycle):
                cyclic.add(target)
                self.canonical_to_targets[resolved.name].append(target)
            elif isinstance(resolved, _Ambiguous):
                ambiguous[target] = resolved.reason
        self.cyclic_targets: frozenset[str] = frozenset(cyclic)
        self.ambiguous_targets: dict[str, str] = ambiguous
        self.all_target_names = frozenset(all_target_names)
        self.owner_targets: dict[str, tuple[str, ...]] = {
            owner: tuple(sorted(items)) for owner, items in owner_map.items()
        }

    def _module_split(self, name: str) -> tuple[str, str] | None:
        for module in self.module_names:
            prefix = f"{module}."
            if name.startswith(prefix):
                attr = name[len(prefix):]
                if attr:
                    return module, attr
        return None

    def canonical(self, name: str) -> _Binding:
        if name in self.targets:
            return name
        return self._follow(name, set())

    def _follow_ambiguous(
        self,
        binding: _Ambiguous,
        suffix: str,
        visited: set[str],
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

    def _follow(self, name: str, visited: set[str]) -> _Binding:
        if name in visited:
            return _Cycle(name)
        visited.add(name)
        split = self._module_split(name)
        if split is None:
            return name
        module, rest = split
        attr, dot, suffix = rest.partition(".")
        exports = self.module_exports.get(module)
        if exports is None or attr not in exports:
            return name
        target = exports[attr]
        if isinstance(target, _Ambiguous):
            return self._follow_ambiguous(target, suffix if dot else "", visited)
        if isinstance(target, _DynamicRef):
            return target.append(tuple(suffix.split(".")) if dot else ())
        if isinstance(target, (_Cycle, _Namespace)):
            return target
        if not isinstance(target, str):
            return name
        next_name = f"{target}.{suffix}" if dot else target
        if next_name == name:
            return name
        return self._follow(next_name, visited)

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
            resolved = self.canonical(ref.prefix)
            if isinstance(resolved, str):
                return self._targets_for_name(resolved)
            matched: list[str] = []
            for atom in _atoms(resolved):
                if isinstance(atom, str):
                    matched.extend(self._targets_for_name(atom))
                elif isinstance(atom, _DynamicRef):
                    matched.extend(self._targets_under_dynamic(atom, visited | {ref.prefix}))
            return list(dict.fromkeys(matched))
        if ref.attrs:
            suffix = "." + ".".join(ref.attrs)
            prefix = f"{ref.prefix}."
            matched = []
            for candidate in sorted(self.all_target_names):
                if candidate.startswith(prefix) and candidate.endswith(suffix):
                    matched.extend(self._targets_for_name(candidate))
            return list(dict.fromkeys(matched))
        return list(self.owner_targets.get(ref.prefix, ()))

    def resolve_dotted(self, parts: tuple[str, ...], head: _Binding) -> _Binding:
        if not parts:
            return _UNKNOWN
        tail = parts[1:]
        if isinstance(head, _DynamicRef):
            return head.append(tail)
        if isinstance(head, _Ambiguous):
            return self._follow_ambiguous(head, ".".join(tail), set())
        if not isinstance(head, str):
            return head
        full = f"{head}.{'.'.join(tail)}" if tail else head
        return self.canonical(full)

    def _ambiguous_for_atom(self, atom: _Atom, reason: str) -> list[tuple[str, str]]:
        if isinstance(atom, _DynamicRef):
            return [(target, atom.reason) for target in self._targets_under_dynamic(atom)]
        if isinstance(atom, _Cycle):
            msg = f"unresolved re-export cycle involving {atom.name}"
            return [(target, msg) for target in self._targets_for_name(atom.name)]
        if isinstance(atom, str):
            return [(target, reason) for target in self._targets_for_name(atom)]
        return []

    def matching_targets(self, binding: _Binding) -> tuple[list[str], list[tuple[str, str]]]:
        if isinstance(binding, (_DynamicRef, _Cycle)):
            return [], self._ambiguous_for_atom(binding, "")
        if isinstance(binding, _Ambiguous):
            matches: list[tuple[str, str]] = []
            seen: set[str] = set()
            for atom in sorted(binding.items, key=repr):
                for target, reason in self._ambiguous_for_atom(atom, binding.reason):
                    if target not in seen:
                        seen.add(target)
                        matches.append((target, reason))
            return [], matches
        if isinstance(binding, str):
            resolved_targets: list[str] = []
            ambiguous_targets: list[tuple[str, str]] = []
            for target in self._targets_for_name(binding):
                if target in self.cyclic_targets:
                    ambiguous_targets.append((target, f"unresolved re-export cycle involving {target}"))
                elif target in self.ambiguous_targets:
                    ambiguous_targets.append((target, self.ambiguous_targets[target]))
                else:
                    resolved_targets.append(target)
            return resolved_targets, ambiguous_targets
        return [], []


def _pattern_names(pattern: ast.pattern) -> list[str]:
    names: list[str] = []
    match pattern:
        case ast.MatchAs(name=name, pattern=inner):
            if name is not None:
                names.append(name)
            if inner is not None:
                names.extend(_pattern_names(inner))
        case ast.MatchStar(name=name) if name is not None:
            names.append(name)
        case ast.MatchMapping(patterns=patterns, rest=rest):
            for inner in patterns:
                names.extend(_pattern_names(inner))
            if rest is not None:
                names.append(rest)
        case ast.MatchSequence(patterns=patterns):
            for inner in patterns:
                names.extend(_pattern_names(inner))
        case ast.MatchClass(patterns=patterns, kwd_patterns=kwd_patterns):
            for inner in (*patterns, *kwd_patterns):
                names.extend(_pattern_names(inner))
        case ast.MatchOr(patterns=patterns):
            for inner in patterns:
                names.extend(_pattern_names(inner))
    return names


def _param_names(args: ast.arguments) -> list[str]:
    names = [arg.arg for arg in (*args.posonlyargs, *args.args, *args.kwonlyargs)]
    if args.vararg is not None:
        names.append(args.vararg.arg)
    if args.kwarg is not None:
        names.append(args.kwarg.arg)
    return names


def _scope_names(body: Sequence[ast.stmt]) -> tuple[set[str], set[str]]:
    locals_found: set[str] = set()
    globals_declared: set[str] = set()
    nonlocals: set[str] = set()

    def scan(statements: Sequence[ast.stmt]) -> None:
        for stmt in statements:
            match stmt:
                case ast.Global(names=names):
                    globals_declared.update(names)
                case ast.Nonlocal(names=names):
                    nonlocals.update(names)
                case ast.FunctionDef(name=name) | ast.AsyncFunctionDef(name=name) | ast.ClassDef(name=name):
                    locals_found.add(name)
                case ast.Import(names=aliases):
                    for alias in aliases:
                        locals_found.add(alias.asname or alias.name.split(".")[0])
                case ast.ImportFrom(names=aliases):
                    for alias in aliases:
                        if alias.name != "*":
                            locals_found.add(alias.asname or alias.name)
                case ast.Assign(targets=lhs):
                    for target in lhs:
                        locals_found.update(assignment_names(target))
                case ast.AnnAssign(target=target):
                    locals_found.update(assignment_names(target))
                case ast.AugAssign(target=target):
                    locals_found.update(assignment_names(target))
                case ast.For(target=target, body=inner, orelse=orelse) | ast.AsyncFor(
                    target=target, body=inner, orelse=orelse,
                ):
                    locals_found.update(assignment_names(target))
                    scan(inner)
                    scan(orelse)
                case ast.While(body=inner, orelse=orelse) | ast.If(body=inner, orelse=orelse):
                    scan(inner)
                    scan(orelse)
                case ast.With(items=items, body=inner) | ast.AsyncWith(items=items, body=inner):
                    for item in items:
                        if item.optional_vars is not None:
                            locals_found.update(assignment_names(item.optional_vars))
                    scan(inner)
                case ast.Try(body=inner, handlers=handlers, orelse=orelse, finalbody=finalbody) | ast.TryStar(
                    body=inner, handlers=handlers, orelse=orelse, finalbody=finalbody,
                ):
                    scan(inner)
                    for handler in handlers:
                        if handler.name is not None:
                            locals_found.add(handler.name)
                        scan(handler.body)
                    scan(orelse)
                    scan(finalbody)
                case ast.Match(cases=cases):
                    for case in cases:
                        locals_found.update(_pattern_names(case.pattern))
                        scan(case.body)
    scan(body)
    return locals_found - globals_declared - nonlocals, globals_declared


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
        global_bindings: _ScopeMap | None,
    ) -> None:
        self.path = path
        self.module_name = module_name
        self.package = package
        self.resolver = resolver
        self.targets = resolver.targets
        self.global_bindings = global_bindings
        self.module_globals: _ScopeMap = {}
        self.evidence: list[CallEvidence] = []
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

    def _lookup_name(self, name: str, env: _ScopeMap) -> _Binding:
        if name in env:
            return env[name]
        if name in self.module_globals:
            return self.module_globals[name]
        if name in _BUILTIN_LOOKUPS:
            return name
        return _UNKNOWN

    def _eval_expr_binding(self, node: ast.expr, env: _ScopeMap) -> _Binding:
        if isinstance(node, ast.IfExp):
            left = self._eval_expr_binding(node.body, env)
            right = self._eval_expr_binding(node.orelse, env)
            return _join((left, right), "conditional expression")
        if isinstance(node, ast.Attribute) and node.attr == NAMESPACE_DICT:
            return _Namespace(self._eval_expr_binding(node.value, env))
        parts = callee_parts(node)
        if parts:
            return self.resolver.resolve_dotted(parts, self._lookup_name(parts[0], env))
        if isinstance(node, ast.Attribute):
            owner = self._eval_expr_binding(node.value, env)
            return self.resolver.resolve_dotted(("_", node.attr), owner)
        if isinstance(node, ast.Call):
            return self._eval_call_binding(node, env)
        if isinstance(node, ast.Subscript):
            return self._eval_subscript_binding(node, env)
        if isinstance(node, ast.NamedExpr):
            return self._eval_expr_binding(node.value, env)
        return _UNKNOWN

    def _eval_call_binding(self, node: ast.Call, env: _ScopeMap) -> _Binding:
        callee = self._eval_expr_binding(node.func, env)

        def invoke(atom: _Atom) -> _Binding:
            if not isinstance(atom, str):
                return _UNKNOWN
            if atom in _IMPORT_CALLERS and node.args:
                return _constant_str(node.args[0]) or _UNKNOWN
            if atom in _ATTR_LOOKUPS and len(node.args) >= 2:
                base = self._eval_expr_binding(node.args[0], env)
                return _dynamic_from_getattr(base, _constant_str(node.args[1]))
            if atom in _VARS_LOOKUPS and node.args:
                return _Namespace(self._eval_expr_binding(node.args[0], env))
            if atom in _GLOBALS_LOOKUPS | _LOCALS_LOOKUPS | _VARS_LOOKUPS:
                return _Namespace(module_scope=atom in _GLOBALS_LOOKUPS)
            return _UNKNOWN

        return _map_binding(callee, invoke)

    def _eval_subscript_binding(self, node: ast.Subscript, env: _ScopeMap) -> _Binding:
        key = _constant_str(node.slice)
        container = self._eval_expr_binding(node.value, env)

        def lookup(atom: _Atom) -> _Binding:
            if atom == _SYS_MODULES and key is not None:
                return _DynamicRef(key, f"dynamic lookup sys.modules[{key!r}]", exact=True)
            if not isinstance(atom, _Namespace):
                return _UNKNOWN
            if atom.base is not None:
                return _dynamic_from_getattr(atom.base, key)
            if key is None:
                namespace = self.module_globals if atom.module_scope else env
                return _join(
                    (_dynamic_from_namespace(value, name) for name, value in namespace.items()),
                    "dynamic namespace key",
                )
            if atom.module_scope:
                return _dynamic_from_namespace(self.module_globals.get(key, _UNKNOWN), key)
            found = self._lookup_name(key, env)
            return _dynamic_from_namespace(found, key)

        return _map_binding(container, lookup)

    def _emit_dynamic(self, binding: _Binding, line: int) -> None:
        if isinstance(binding, (_DynamicRef, _Ambiguous)):
            _, ambiguous = self.resolver.matching_targets(binding)
            for target, reason in ambiguous:
                self._emit(target, line, "ambiguous", reason)

    def _visit_expr(
        self,
        node: ast.expr,
        env: _ScopeMap,
        class_outer: _ScopeMap | None,
    ) -> None:
        match node:
            case ast.Call():
                func_binding = self._eval_expr_binding(node.func, env)
                self._record_binding_call(func_binding, node.lineno)
                self._emit_dynamic(self._eval_call_binding(node, env), node.lineno)
                self._visit_expr(node.func, env, class_outer)
                for arg in node.args:
                    self._visit_expr(arg, env, class_outer)
                for keyword in node.keywords:
                    self._visit_expr(keyword.value, env, class_outer)
            case ast.Subscript():
                self._emit_dynamic(self._eval_subscript_binding(node, env), node.lineno)
                self._visit_expr(node.value, env, class_outer)
                self._visit_expr(node.slice, env, class_outer)
            case ast.Lambda():
                for default in (*node.args.defaults, *node.args.kw_defaults):
                    if default is not None:
                        self._visit_expr(default, env, class_outer)
                self._visit_deferred(node, self._nested_outer(env, class_outer))
            case ast.ListComp() | ast.SetComp() | ast.DictComp() | ast.GeneratorExp():
                elements = [node.key, node.value] if isinstance(node, ast.DictComp) else [node.elt]
                self._visit_comprehension(node.generators, elements, env, class_outer)
            case ast.NamedExpr(target=target, value=value):
                self._visit_expr(value, env, class_outer)
                env[target.id] = self._eval_expr_binding(value, env)
            case _:
                for child in ast.iter_child_nodes(node):
                    if isinstance(child, ast.expr):
                        self._visit_expr(child, env, class_outer)

    def _visit_comprehension(
        self,
        generators: list[ast.comprehension],
        elements: list[ast.expr],
        env: _ScopeMap,
        class_outer: _ScopeMap | None,
    ) -> None:
        inner = self._nested_outer(env, class_outer).copy()
        for index, generator in enumerate(generators):
            iter_env = env if index == 0 else inner
            iter_outer = class_outer if index == 0 else None
            self._visit_expr(generator.iter, iter_env, iter_outer)
            for name in assignment_names(generator.target):
                inner[name] = _UNKNOWN
            for condition in generator.ifs:
                self._visit_expr(condition, inner, None)
        for element in elements:
            self._visit_expr(element, inner, None)

    def _visit_decorator(
        self,
        decorator: ast.expr,
        env: _ScopeMap,
        class_outer: _ScopeMap | None,
    ) -> None:
        if isinstance(decorator, ast.Call):
            self._visit_expr(decorator, env, class_outer)
            return
        binding = self._eval_expr_binding(decorator, env)
        self._record_binding_call(binding, decorator.lineno)
        self._visit_expr(decorator, env, class_outer)

    def _nested_outer(self, env: _ScopeMap, class_outer: _ScopeMap | None) -> _ScopeMap:
        if env is self.module_globals:
            return {}
        return class_outer if class_outer is not None else env

    def _visit_deferred(self, node: _FuncLike | ast.Lambda, outer: _ScopeMap) -> None:
        if self.global_bindings is None:
            return
        inner = outer.copy()
        for param in _param_names(node.args):
            inner[param] = _UNKNOWN
        live = self.module_globals
        self.module_globals = self.global_bindings
        if isinstance(node, ast.Lambda):
            self._visit_expr(node.body, inner, None)
        else:
            local_names, declared_globals = _scope_names(node.body)
            for name in declared_globals:
                inner.pop(name, None)
            for local in local_names:
                inner[local] = _UNKNOWN
            self._enclosing.append(node.name)
            self._visit_body(node.body, inner, class_outer=None)
            self._enclosing.pop()
        self.module_globals = live

    def _visit_function(
        self,
        node: _FuncLike,
        env: _ScopeMap,
        class_outer: _ScopeMap | None,
    ) -> None:
        for decorator in node.decorator_list:
            self._visit_decorator(decorator, env, class_outer)
        for default in (*node.args.defaults, *node.args.kw_defaults):
            if default is not None:
                self._visit_expr(default, env, class_outer)
        for arg in (
            *node.args.posonlyargs, *node.args.args, *node.args.kwonlyargs,
            *([node.args.vararg] if node.args.vararg else []),
            *([node.args.kwarg] if node.args.kwarg else []),
        ):
            if arg.annotation is not None:
                self._visit_expr(arg.annotation, env, class_outer)
        if node.returns is not None:
            self._visit_expr(node.returns, env, class_outer)
        self._visit_deferred(node, self._nested_outer(env, class_outer))
        if not self._enclosing and self.module_name is not None:
            env[node.name] = f"{self.module_name}.{node.name}"
        else:
            env[node.name] = _UNKNOWN

    def _visit_class(
        self,
        node: ast.ClassDef,
        env: _ScopeMap,
        class_outer: _ScopeMap | None,
    ) -> None:
        for decorator in node.decorator_list:
            self._visit_decorator(decorator, env, class_outer)
        for base in node.bases:
            self._visit_expr(base, env, class_outer)
        for keyword in node.keywords:
            self._visit_expr(keyword.value, env, class_outer)
        outer = self._nested_outer(env, class_outer)
        self._enclosing.append(node.name)
        inner = outer.copy()
        _, declared_globals = _scope_names(node.body)
        for name in declared_globals:
            inner.pop(name, None)
        self._visit_body(node.body, inner, class_outer=outer)
        self._enclosing.pop()
        if not self._enclosing and self.module_name is not None:
            env[node.name] = f"{self.module_name}.{node.name}"
        else:
            env[node.name] = _UNKNOWN

    def _visit_loop(
        self,
        node: _LoopLike,
        env: _ScopeMap,
        class_outer: _ScopeMap | None,
    ) -> _ScopeMap:
        loop_env = env.copy()
        if isinstance(node, (ast.For, ast.AsyncFor)):
            self._visit_expr(node.iter, env, class_outer)
            for name in assignment_names(node.target):
                loop_env[name] = _UNKNOWN
        else:
            self._visit_expr(node.test, env, class_outer)
        loop_out = self._visit_body(node.body, loop_env, class_outer=class_outer)
        else_env = env.copy()
        else_out = (
            self._visit_body(node.orelse, else_env, class_outer=class_outer)
            if node.orelse
            else else_env
        )
        return _merge_scopes(env, [loop_out, else_out], "conditional loop binding")

    def _visit_try(
        self,
        node: _TryLike,
        env: _ScopeMap,
        class_outer: _ScopeMap | None,
    ) -> _ScopeMap:
        try_out = self._visit_body(node.body, env.copy(), class_outer=class_outer)
        else_out = (
            self._visit_body(node.orelse, try_out.copy(), class_outer=class_outer)
            if node.orelse
            else try_out.copy()
        )
        branches = [else_out]
        for handler in node.handlers:
            h_env = _merge_scopes(env, [env.copy(), try_out.copy()], "try/except binding")
            if handler.type is not None:
                self._visit_expr(handler.type, h_env, class_outer)
            if handler.name is not None:
                h_env[handler.name] = _UNKNOWN
            branches.append(self._visit_body(handler.body, h_env, class_outer=class_outer))
        merged = _merge_scopes(env, branches, "conditional try/except binding")
        if node.finalbody:
            return self._visit_body(node.finalbody, merged, class_outer=class_outer)
        return merged

    def _visit_body(
        self,
        body: list[ast.stmt],
        env: _ScopeMap,
        *,
        class_outer: _ScopeMap | None,
    ) -> _ScopeMap:
        current = env
        for statement in body:
            if not self._enclosing:
                self.module_globals = current
            current = self._visit_stmt(statement, current, class_outer)
        return current

    def _visit_stmt(
        self,
        node: ast.stmt,
        env: _ScopeMap,
        class_outer: _ScopeMap | None,
    ) -> _ScopeMap:
        match node:
            case ast.Import():
                _record_import(node, env)
            case ast.ImportFrom():
                for target, reason in _record_import_from(node, self.package, env, self.targets):
                    self._emit(target, node.lineno, "ambiguous", reason)
            case ast.FunctionDef() | ast.AsyncFunctionDef():
                self._visit_function(node, env, class_outer)
            case ast.ClassDef():
                self._visit_class(node, env, class_outer)
            case ast.Assign():
                self._visit_expr(node.value, env, class_outer)
                rhs = self._eval_expr_binding(node.value, env)
                for lhs in node.targets:
                    if isinstance(lhs, (ast.Attribute, ast.Subscript)):
                        self._visit_expr(lhs, env, class_outer)
                _assign_targets(node.targets, rhs, env)
            case ast.AnnAssign():
                if node.annotation is not None:
                    self._visit_expr(node.annotation, env, class_outer)
                if node.value is not None:
                    self._visit_expr(node.value, env, class_outer)
                    rhs = self._eval_expr_binding(node.value, env)
                    _assign_targets([node.target], rhs, env)
                elif isinstance(node.target, ast.Name) and node.target.id not in env:
                    env[node.target.id] = _UNKNOWN
            case ast.AugAssign():
                self._visit_expr(node.value, env, class_outer)
                for name in assignment_names(node.target):
                    env[name] = _UNKNOWN
            case ast.If():
                self._visit_expr(node.test, env, class_outer)
                then_out = self._visit_body(node.body, env.copy(), class_outer=class_outer)
                else_out = (
                    self._visit_body(node.orelse, env.copy(), class_outer=class_outer)
                    if node.orelse
                    else env.copy()
                )
                return _merge_scopes(env, [then_out, else_out], "conditional binding")
            case ast.Try() | ast.TryStar():
                return self._visit_try(node, env, class_outer)
            case ast.For() | ast.AsyncFor() | ast.While():
                return self._visit_loop(node, env, class_outer)
            case ast.With() | ast.AsyncWith():
                for item in node.items:
                    self._visit_expr(item.context_expr, env, class_outer)
                    if item.optional_vars is not None:
                        for name in assignment_names(item.optional_vars):
                            env[name] = _UNKNOWN
                return self._visit_body(node.body, env, class_outer=class_outer)
            case ast.Match():
                self._visit_expr(node.subject, env, class_outer)
                branches = []
                for case in node.cases:
                    case_env = env.copy()
                    for name in _pattern_names(case.pattern):
                        case_env[name] = _UNKNOWN
                    if case.guard is not None:
                        self._visit_expr(case.guard, case_env, class_outer)
                    branches.append(self._visit_body(case.body, case_env, class_outer=class_outer))
                return _merge_scopes(env, branches, "conditional match binding")
            case ast.Delete():
                for deleted in node.targets:
                    for name in assignment_names(deleted):
                        env.pop(name, None)
            case ast.Expr():
                self._visit_expr(node.value, env, class_outer)
            case ast.Return() if node.value is not None:
                self._visit_expr(node.value, env, class_outer)
            case ast.Raise():
                if node.exc is not None:
                    self._visit_expr(node.exc, env, class_outer)
                if node.cause is not None:
                    self._visit_expr(node.cause, env, class_outer)
            case ast.Assert():
                self._visit_expr(node.test, env, class_outer)
                if node.msg is not None:
                    self._visit_expr(node.msg, env, class_outer)
            case ast.Global() | ast.Nonlocal():
                return env
        return env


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
    sorted_files = sorted(files)
    identities = imports.identities(sorted_files)
    export_resolver = _ExportResolver({}, frozenset())
    histories: dict[str, _ScopeMap] = {}

    trees: dict[str, ast.Module] = {}
    packages: dict[str, tuple[str, ...]] = {}
    module_exports: dict[str, dict[str, _Binding]] = {}
    file_module_name: dict[str, str | None] = {}
    for path in sorted_files:
        try:
            trees[path] = read_python(path, root / path).tree
        except SourceReadError as error:
            raise GateError(str(error)) from error
        package = imports.package(Path(path))
        packages[path] = package
        names = sorted(identities.get(path, ()))
        file_module_name[path] = names[0] if names else None
        for module_name in names or [""]:
            history: _ScopeMap = {}
            reader = _FileScanner(path, module_name, package, export_resolver, None)
            exports = reader._visit_body(trees[path].body, _ModuleScope(history), class_outer=None)
            histories.setdefault(path, history)
            if module_name:
                module_exports[module_name] = exports

    resolver = _ExportResolver(module_exports, targets)
    evidence: list[CallEvidence] = []
    for path in sorted_files:
        scanner = _FileScanner(path, file_module_name[path], packages[path], resolver, histories[path])
        scanner._visit_body(trees[path].body, {}, class_outer=None)
        evidence.extend(scanner.evidence)
    return sorted(evidence)
