"""Resolve Python call sites and report ownership evidence for configured callables."""
from __future__ import annotations

import ast
from collections import defaultdict
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

from .call_owner import CallEvidence
from .graph_evidence import SourceReadError
from .policy import GateError
from .python_graph import PythonImports, callee_parts
from .python_syntax import assignment_names, read_python

__all__ = ("measure_call_owner",)

_UNKNOWN = object()
_IMPORT_CALLERS = frozenset({"importlib.import_module", "builtins.__import__", "__import__"})
_ATTR_LOOKUPS = frozenset({"getattr", "builtins.getattr"})
_MAPPING_LOOKUPS = frozenset({"globals", "builtins.globals", "locals", "builtins.locals"})
_VARS_LOOKUPS = frozenset({"vars", "builtins.vars"})
_BUILTIN_LOOKUPS = _ATTR_LOOKUPS | _MAPPING_LOOKUPS | _VARS_LOOKUPS | frozenset({"__import__"})


@dataclass(frozen=True)
class _Ambiguous:
    candidates: frozenset[str]
    reason: str


type _Binding = str | _Ambiguous | object
type _ScopeMap = dict[str, _Binding]


def _prefixes_of(targets: frozenset[str]) -> frozenset[str]:
    prefixes: set[str] = set()
    for target in targets:
        parts = target.split(".")
        for end in range(1, len(parts)):
            prefixes.add(".".join(parts[:end]))
    return frozenset(prefixes)


def _is_relevant_name(name: str, targets: frozenset[str], prefixes: frozenset[str]) -> bool:
    if name in targets or name in prefixes:
        return True
    return any(name.startswith(f"{target}.") for target in targets)


def _is_relevant_binding(value: _Binding, targets: frozenset[str], prefixes: frozenset[str]) -> bool:
    if isinstance(value, _Ambiguous):
        return True
    return isinstance(value, str) and _is_relevant_name(value, targets, prefixes)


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


def _binding_candidates(value: _Binding) -> frozenset[str]:
    if isinstance(value, _Ambiguous):
        return value.candidates
    if isinstance(value, str):
        return frozenset({value})
    return frozenset()


def _merge_values(
    values: list[_Binding], targets: frozenset[str], prefixes: frozenset[str], reason: str,
) -> _Binding:
    if not values:
        return _UNKNOWN
    first = values[0]
    if all(
        (item is first) if item is _UNKNOWN else (item == first)
        for item in values[1:]
    ):
        return first
    if not any(_is_relevant_binding(item, targets, prefixes) for item in values):
        return _UNKNOWN
    candidates: set[str] = set()
    reasons: list[str] = []
    for item in values:
        candidates.update(_binding_candidates(item))
        if isinstance(item, _Ambiguous) and item.reason not in reasons:
            reasons.append(item.reason)
    if not reasons:
        reasons.append(reason)
    return _Ambiguous(frozenset(candidates), "; ".join(reasons))


def _merge_scopes(
    base: _ScopeMap,
    branches: list[_ScopeMap],
    targets: frozenset[str],
    prefixes: frozenset[str],
    reason: str,
) -> _ScopeMap:
    if not branches:
        return base.copy()
    names: set[str] = set(base)
    for branch in branches:
        names.update(branch)
    merged: _ScopeMap = {}
    for name in names:
        values = [branch.get(name, _UNKNOWN) for branch in branches]
        merged[name] = _merge_values(values, targets, prefixes, reason)
    return merged


def _resolve_dotted(
    parts: tuple[str, ...],
    env: _ScopeMap,
    resolve_export: _ExportResolver,
) -> _Binding:
    if not parts:
        return _UNKNOWN
    head = parts[0]
    tail = parts[1:]
    binding = env.get(head, _UNKNOWN)
    if isinstance(binding, _Ambiguous):
        if not tail:
            return binding
        suffix = ".".join(tail)
        resolved = [
            resolve_export.canonical(f"{candidate}.{suffix}")
            for candidate in sorted(binding.candidates)
        ]
        relevant = [item for item in resolved if resolve_export.is_relevant_binding(item)]
        if relevant:
            return _merge_values(relevant, resolve_export.targets, resolve_export.prefixes, binding.reason)
        return _UNKNOWN
    if not isinstance(binding, str):
        return _UNKNOWN
    full = f"{binding}.{'.'.join(tail)}" if tail else binding
    return resolve_export.canonical(full)


class _ExportResolver:
    """Resolve unambiguous project re-export chains with cycle detection."""

    def __init__(
        self,
        module_exports: dict[str, dict[str, _Binding]],
        targets: frozenset[str],
    ) -> None:
        self.module_exports = module_exports
        self.targets = targets
        self.prefixes = _prefixes_of(targets)
        self.module_names = sorted(module_exports, key=len, reverse=True)
        self.canonical_to_targets: dict[str, list[str]] = defaultdict(list)
        owners: set[str] = {target.rpartition(".")[0] for target in targets}
        for target in sorted(targets):
            resolved = self._follow(target, set())
            if isinstance(resolved, str):
                self.canonical_to_targets[resolved].append(target)
                owners.add(resolved.rpartition(".")[0])
        self.owners: frozenset[str] = frozenset(owners)

    def is_relevant_binding(self, value: _Binding) -> bool:
        return _is_relevant_binding(value, self.targets, self.prefixes)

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

    def _follow(self, name: str, visited: set[str]) -> _Binding:
        if name in visited:
            return name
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
            if not dot:
                return target
            candidates: list[_Binding] = [
                self._follow(f"{candidate}.{suffix}", visited.copy())
                for candidate in sorted(target.candidates)
            ]
            return _merge_values(candidates, self.targets, self.prefixes, target.reason)
        if not isinstance(target, str):
            return name
        next_name = f"{target}.{suffix}" if dot else target
        if next_name == name:
            return name
        if next_name in self.targets:
            return next_name
        return self._follow(next_name, visited)

    def matching_targets(self, binding: _Binding) -> tuple[list[str], list[tuple[str, str]]]:
        if isinstance(binding, _Ambiguous):
            ambiguous_matches: list[tuple[str, str]] = []
            seen: set[str] = set()
            for candidate in sorted(binding.candidates):
                for target in self._targets_for_name(candidate):
                    if target not in seen:
                        seen.add(target)
                        ambiguous_matches.append((target, binding.reason))
            return [], ambiguous_matches
        if isinstance(binding, str):
            return self._targets_for_name(binding), []
        return [], []

    def _targets_for_name(self, name: str) -> list[str]:
        matched: list[str] = []
        if name in self.targets:
            matched.append(name)
        for target in self.canonical_to_targets.get(name, ()):
            if target not in matched:
                matched.append(target)
        return matched


def _record_import(
    node: ast.Import,
    env: _ScopeMap,
    targets: frozenset[str],
    prefixes: frozenset[str],
) -> None:
    for alias in node.names:
        if alias.asname:
            local = alias.asname
            resolved = alias.name
        else:
            local = alias.name.split(".")[0]
            resolved = local
        previous = env.get(local)
        if isinstance(previous, _Ambiguous):
            env[local] = _merge_values(
                [previous, resolved], targets, prefixes, f"ambiguous import of {local}",
            )
        else:
            env[local] = resolved


def _record_import_from(
    node: ast.ImportFrom,
    package: tuple[str, ...],
    env: _ScopeMap,
    targets: frozenset[str],
    prefixes: frozenset[str],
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
        if module is None:
            env[local] = _UNKNOWN
        else:
            env[local] = f"{module}.{alias.name}"
    return wildcards


def _extract_module_exports(
    tree: ast.Module,
    module_name: str,
    package: tuple[str, ...],
    targets: frozenset[str],
    prefixes: frozenset[str],
) -> dict[str, _Binding]:
    def collect_block(statements: list[ast.stmt], base: _ScopeMap) -> _ScopeMap:
        env = base.copy()
        for statement in statements:
            match statement:
                case ast.Import():
                    _record_import(statement, env, targets, prefixes)
                case ast.ImportFrom():
                    _record_import_from(statement, package, env, targets, prefixes)
                case ast.FunctionDef(name=name) | ast.AsyncFunctionDef(name=name) | ast.ClassDef(name=name):
                    env[name] = f"{module_name}.{name}"
                case ast.Assign(targets=lhs, value=value):
                    parts = callee_parts(value)
                    for target in lhs:
                        for name in assignment_names(target):
                            if isinstance(target, ast.Name) and parts:
                                head = env.get(parts[0], _UNKNOWN)
                                if isinstance(head, str):
                                    env[name] = f"{head}.{'.'.join(parts[1:])}" if len(parts) > 1 else head
                                elif isinstance(head, _Ambiguous):
                                    tail = f".{'.'.join(parts[1:])}" if len(parts) > 1 else ""
                                    env[name] = _Ambiguous(
                                        frozenset(f"{cand}{tail}" for cand in head.candidates),
                                        head.reason,
                                    )
                                else:
                                    env[name] = _UNKNOWN
                            else:
                                env[name] = _UNKNOWN
                case ast.AnnAssign(target=target, value=value) if value is not None:
                    parts = callee_parts(value)
                    for name in assignment_names(target):
                        if isinstance(target, ast.Name) and parts:
                            head = env.get(parts[0], _UNKNOWN)
                            if isinstance(head, str):
                                env[name] = f"{head}.{'.'.join(parts[1:])}" if len(parts) > 1 else head
                            else:
                                env[name] = _UNKNOWN
                        else:
                            env[name] = _UNKNOWN
                case ast.If(body=body, orelse=orelse):
                    branches = [collect_block(body, env)]
                    branches.append(collect_block(orelse, env) if orelse else env.copy())
                    env = _merge_scopes(env, branches, targets, prefixes, "conditional binding")
                case ast.Try(body=body, handlers=handlers, orelse=orelse, finalbody=finalbody):
                    after_try = collect_block(body, env)
                    after_orelse = collect_block(orelse, after_try) if orelse else after_try
                    handler_envs = [collect_block(handler.body, after_try) for handler in handlers]
                    branches = [after_orelse, *handler_envs]
                    env = _merge_scopes(env, branches, targets, prefixes, "conditional try/except binding")
                    if finalbody:
                        env = collect_block(finalbody, env)
                case ast.TryStar(body=body, handlers=handlers, orelse=orelse, finalbody=finalbody):
                    after_try = collect_block(body, env)
                    after_orelse = collect_block(orelse, after_try) if orelse else after_try
                    handler_envs = [collect_block(handler.body, after_try) for handler in handlers]
                    branches = [after_orelse, *handler_envs]
                    env = _merge_scopes(env, branches, targets, prefixes, "conditional try/except binding")
                    if finalbody:
                        env = collect_block(finalbody, env)
                case ast.With(body=body) | ast.AsyncWith(body=body):
                    for item in statement.items:
                        if item.optional_vars is not None:
                            for name in assignment_names(item.optional_vars):
                                env[name] = _UNKNOWN
                    env = collect_block(body, env)
                case ast.Delete(targets=lhs):
                    for target in lhs:
                        for name in assignment_names(target):
                            env.pop(name, None)
        return env

    return collect_block(tree.body, {})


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
    names: list[str] = []
    for arg in (*args.posonlyargs, *args.args, *args.kwonlyargs):
        names.append(arg.arg)
    if args.vararg is not None:
        names.append(args.vararg.arg)
    if args.kwarg is not None:
        names.append(args.kwarg.arg)
    return names


def _constant_str(node: ast.expr) -> str | None:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    return None


class _FileScanner:
    """Walk one Python AST with exact lexical scoping to collect ownership evidence."""

    def __init__(
        self,
        path: str,
        package: tuple[str, ...],
        resolver: _ExportResolver,
    ) -> None:
        self.path = path
        self.package = package
        self.resolver = resolver
        self.targets = resolver.targets
        self.prefixes = resolver.prefixes
        self.owners = resolver.owners
        self.evidence: list[CallEvidence] = []
        self._seen: set[tuple[str, str, int, str, str, str]] = set()
        self._enclosing: list[str] = []

    def _scope_name(self) -> str:
        return ".".join(self._enclosing) if self._enclosing else "<module>"

    def _emit(
        self,
        target: str,
        line: int,
        status: str,
        detail: str = "",
    ) -> None:
        enclosing = self._scope_name()
        key = (target, self.path, line, enclosing, status, detail)
        if key in self._seen:
            return
        self._seen.add(key)
        resolved_status: Literal["resolved", "ambiguous"] = (
            "resolved" if status == "resolved" else "ambiguous"
        )
        self.evidence.append(CallEvidence(
            target=target,
            path=self.path,
            line=line,
            enclosing=enclosing,
            status=resolved_status,
            detail=detail,
        ))

    def _record_binding_call(self, binding: _Binding, line: int) -> None:
        resolved, ambiguous = self.resolver.matching_targets(binding)
        for target in resolved:
            self._emit(target, line, "resolved")
        for target, reason in ambiguous:
            self._emit(target, line, "ambiguous", reason)

    def _eval_expr_binding(self, node: ast.expr, env: _ScopeMap) -> _Binding:
        parts = callee_parts(node)
        if parts:
            if len(parts) == 1 and parts[0] not in env and parts[0] in _BUILTIN_LOOKUPS:
                return parts[0]
            return _resolve_dotted(parts, env, self.resolver)
        if isinstance(node, ast.Call):
            callee = self._eval_expr_binding(node.func, env)
            if isinstance(callee, str) and callee in _IMPORT_CALLERS and node.args:
                mod = _constant_str(node.args[0])
                if mod is not None:
                    return mod
        return _UNKNOWN

    def _check_dynamic_lookup(self, node: ast.Call, env: _ScopeMap) -> None:
        callee_binding = self._eval_expr_binding(node.func, env)
        if not isinstance(callee_binding, str):
            return
        if callee_binding in _ATTR_LOOKUPS and len(node.args) >= 2:
            base = self._eval_expr_binding(node.args[0], env)
            attr = _constant_str(node.args[1])
            if isinstance(base, str):
                if attr is not None:
                    candidate = f"{base}.{attr}"
                    resolved = self.resolver.canonical(candidate)
                    matched, ambiguous = self.resolver.matching_targets(resolved)
                    for target in matched:
                        self._emit(target, node.lineno, "ambiguous", f"dynamic lookup {candidate}")
                    for target, reason in ambiguous:
                        self._emit(target, node.lineno, "ambiguous", f"dynamic lookup {candidate}: {reason}")
                elif base in self.owners:
                    for target in sorted(self.targets):
                        if target.rpartition(".")[0] == base:
                            self._emit(
                                target, node.lineno, "ambiguous", f"dynamic attribute lookup on {base}",
                            )
            elif isinstance(base, _Ambiguous) and attr is not None:
                for candidate_base in sorted(base.candidates):
                    candidate = f"{candidate_base}.{attr}"
                    matched, _ = self.resolver.matching_targets(self.resolver.canonical(candidate))
                    for target in matched:
                        self._emit(target, node.lineno, "ambiguous", f"dynamic lookup {candidate}")
        elif callee_binding in _VARS_LOOKUPS and len(node.args) == 1:
            base = self._eval_expr_binding(node.args[0], env)
            if isinstance(base, str) and base in self.owners:
                for target in sorted(self.targets):
                    if target.rpartition(".")[0] == base:
                        self._emit(target, node.lineno, "ambiguous", f"dynamic namespace lookup vars({base})")

    def _check_subscript_lookup(self, node: ast.Subscript, env: _ScopeMap) -> None:
        key = _constant_str(node.slice)
        if isinstance(node.value, ast.Call):
            callee = self._eval_expr_binding(node.value.func, env)
            if isinstance(callee, str) and callee in _MAPPING_LOOKUPS and key is not None:
                binding = env.get(key, _UNKNOWN)
                matched, ambiguous = self.resolver.matching_targets(binding)
                for target in matched:
                    self._emit(target, node.lineno, "ambiguous", f"dynamic namespace lookup for {key}")
                for target, reason in ambiguous:
                    self._emit(
                        target, node.lineno, "ambiguous", f"dynamic namespace lookup for {key}: {reason}",
                    )
            elif isinstance(callee, str) and callee in _VARS_LOOKUPS and len(node.value.args) == 1:
                base = self._eval_expr_binding(node.value.args[0], env)
                if isinstance(base, str):
                    if key is not None:
                        candidate = f"{base}.{key}"
                        matched, _ = self.resolver.matching_targets(self.resolver.canonical(candidate))
                        for target in matched:
                            self._emit(target, node.lineno, "ambiguous", f"dynamic lookup {candidate}")
                    elif base in self.owners:
                        for target in sorted(self.targets):
                            if target.rpartition(".")[0] == base:
                                self._emit(
                                    target, node.lineno, "ambiguous", f"dynamic lookup on vars({base})",
                                )
        else:
            key = _constant_str(node.slice)
            if key is not None and key in self.owners:
                parts = callee_parts(node.value)
                if parts == ("sys", "modules") or (
                    parts and parts[-1] == "modules"
                    and self._eval_expr_binding(node.value, env) == "sys.modules"
                ):
                    for target in sorted(self.targets):
                        if target.rpartition(".")[0] == key:
                            self._emit(
                                target, node.lineno, "ambiguous", f"dynamic lookup sys.modules[{key!r}]",
                            )

    def _visit_expr(self, node: ast.expr, env: _ScopeMap) -> None:
        match node:
            case ast.Call():
                func_binding = self._eval_expr_binding(node.func, env)
                self._record_binding_call(func_binding, node.lineno)
                self._check_dynamic_lookup(node, env)
                self._visit_expr(node.func, env)
                for arg in node.args:
                    self._visit_expr(arg, env)
                for keyword in node.keywords:
                    self._visit_expr(keyword.value, env)
            case ast.Subscript():
                self._check_subscript_lookup(node, env)
                self._visit_expr(node.value, env)
                self._visit_expr(node.slice, env)
            case ast.Lambda():
                for default in (*node.args.defaults, *node.args.kw_defaults):
                    if default is not None:
                        self._visit_expr(default, env)
                inner = env.copy()
                for param in _param_names(node.args):
                    inner[param] = _UNKNOWN
                self._visit_expr(node.body, inner)
            case ast.ListComp() | ast.SetComp() | ast.GeneratorExp():
                self._visit_comprehension(node.generators, [node.elt], env)
            case ast.DictComp():
                self._visit_comprehension(node.generators, [node.key, node.value], env)
            case ast.NamedExpr(target=target, value=value):
                self._visit_expr(value, env)
                env[target.id] = self._eval_expr_binding(value, env)
            case _:
                for child in ast.iter_child_nodes(node):
                    if isinstance(child, ast.expr):
                        self._visit_expr(child, env)

    def _visit_comprehension(
        self,
        generators: list[ast.comprehension],
        elements: list[ast.expr],
        env: _ScopeMap,
    ) -> None:
        inner = env.copy()
        for index, generator in enumerate(generators):
            self._visit_expr(generator.iter, env if index == 0 else inner)
            for name in assignment_names(generator.target):
                inner[name] = _UNKNOWN
            for condition in generator.ifs:
                self._visit_expr(condition, inner)
        for element in elements:
            self._visit_expr(element, inner)

    def _visit_decorator(self, decorator: ast.expr, env: _ScopeMap) -> None:
        if isinstance(decorator, ast.Call):
            self._visit_expr(decorator, env)
            return
        binding = self._eval_expr_binding(decorator, env)
        self._record_binding_call(binding, decorator.lineno)
        self._visit_expr(decorator, env)

    def _visit_function(
        self,
        node: ast.FunctionDef | ast.AsyncFunctionDef,
        closure_env: _ScopeMap,
        current_env: _ScopeMap,
    ) -> None:
        for decorator in node.decorator_list:
            self._visit_decorator(decorator, current_env)
        for default in (*node.args.defaults, *node.args.kw_defaults):
            if default is not None:
                self._visit_expr(default, current_env)
        for arg in (
            *node.args.posonlyargs, *node.args.args, *node.args.kwonlyargs,
            *([node.args.vararg] if node.args.vararg else []),
            *([node.args.kwarg] if node.args.kwarg else []),
        ):
            if arg.annotation is not None:
                self._visit_expr(arg.annotation, current_env)
        if node.returns is not None:
            self._visit_expr(node.returns, current_env)
        inner = closure_env.copy()
        for param in _param_names(node.args):
            inner[param] = _UNKNOWN
        self._enclosing.append(node.name)
        self._visit_body(node.body, inner, inner)
        self._enclosing.pop()
        current_env[node.name] = _UNKNOWN

    def _visit_class(
        self,
        node: ast.ClassDef,
        closure_env: _ScopeMap,
        current_env: _ScopeMap,
    ) -> None:
        for decorator in node.decorator_list:
            self._visit_decorator(decorator, current_env)
        for base in node.bases:
            self._visit_expr(base, current_env)
        for keyword in node.keywords:
            self._visit_expr(keyword.value, current_env)
        class_env = closure_env.copy()
        self._enclosing.append(node.name)
        self._visit_body(node.body, closure_env, class_env)
        self._enclosing.pop()
        current_env[node.name] = _UNKNOWN

    def _visit_body(
        self,
        body: list[ast.stmt],
        closure_env: _ScopeMap,
        env: _ScopeMap,
    ) -> _ScopeMap:
        current = env
        for statement in body:
            current = self._visit_stmt(statement, closure_env, current)
        return current

    def _visit_stmt(
        self,
        node: ast.stmt,
        closure_env: _ScopeMap,
        env: _ScopeMap,
    ) -> _ScopeMap:
        is_same_scope = closure_env is env
        match node:
            case ast.Import():
                _record_import(node, env, self.targets, self.prefixes)
            case ast.ImportFrom():
                wildcards = _record_import_from(node, self.package, env, self.targets, self.prefixes)
                for target, reason in wildcards:
                    self._emit(target, node.lineno, "ambiguous", reason)
            case ast.FunctionDef() | ast.AsyncFunctionDef():
                self._visit_function(node, closure_env, env)
            case ast.ClassDef():
                self._visit_class(node, closure_env, env)
            case ast.Assign():
                self._visit_expr(node.value, env)
                rhs = self._eval_expr_binding(node.value, env)
                for lhs in node.targets:
                    if isinstance(lhs, ast.Name):
                        env[lhs.id] = rhs
                    else:
                        if isinstance(lhs, (ast.Attribute, ast.Subscript)):
                            self._visit_expr(lhs, env)
                        for name in assignment_names(lhs):
                            env[name] = _UNKNOWN
            case ast.AnnAssign():
                if node.annotation is not None:
                    self._visit_expr(node.annotation, env)
                if node.value is not None:
                    self._visit_expr(node.value, env)
                    rhs = self._eval_expr_binding(node.value, env)
                    if isinstance(node.target, ast.Name):
                        env[node.target.id] = rhs
                    else:
                        for name in assignment_names(node.target):
                            env[name] = _UNKNOWN
                elif isinstance(node.target, ast.Name) and node.target.id not in env:
                    env[node.target.id] = _UNKNOWN
            case ast.AugAssign():
                self._visit_expr(node.value, env)
                for name in assignment_names(node.target):
                    env[name] = _UNKNOWN
            case ast.If():
                self._visit_expr(node.test, env)
                then_env = env.copy()
                else_env = env.copy()
                then_out = self._visit_body(node.body, then_env if is_same_scope else closure_env, then_env)
                else_out = (
                    self._visit_body(node.orelse, else_env if is_same_scope else closure_env, else_env)
                    if node.orelse
                    else else_env
                )
                return _merge_scopes(
                    env, [then_out, else_out], self.targets, self.prefixes, "conditional binding",
                )
            case ast.Try() | ast.TryStar():
                try_env = env.copy()
                try_out = self._visit_body(node.body, try_env if is_same_scope else closure_env, try_env)
                else_env = try_out.copy()
                else_out = (
                    self._visit_body(node.orelse, else_env if is_same_scope else closure_env, else_env)
                    if node.orelse
                    else else_env
                )
                branches = [else_out]
                for handler in node.handlers:
                    h_env = _merge_scopes(
                        env, [env.copy(), try_out.copy()], self.targets, self.prefixes, "try/except binding",
                    )
                    if handler.type is not None:
                        self._visit_expr(handler.type, h_env)
                    if handler.name is not None:
                        h_env[handler.name] = _UNKNOWN
                    h_closure = h_env if is_same_scope else closure_env
                    branches.append(self._visit_body(handler.body, h_closure, h_env))
                merged = _merge_scopes(
                    env, branches, self.targets, self.prefixes, "conditional try/except binding",
                )
                if node.finalbody:
                    final_closure = merged if is_same_scope else closure_env
                    return self._visit_body(node.finalbody, final_closure, merged)
                return merged
            case ast.For() | ast.AsyncFor():
                self._visit_expr(node.iter, env)
                loop_env = env.copy()
                for name in assignment_names(node.target):
                    loop_env[name] = _UNKNOWN
                loop_out = self._visit_body(node.body, loop_env if is_same_scope else closure_env, loop_env)
                else_env = env.copy()
                else_out = (
                    self._visit_body(node.orelse, else_env if is_same_scope else closure_env, else_env)
                    if node.orelse
                    else else_env
                )
                return _merge_scopes(
                    env, [loop_out, else_out], self.targets, self.prefixes, "conditional loop binding",
                )
            case ast.While():
                self._visit_expr(node.test, env)
                loop_env = env.copy()
                loop_out = self._visit_body(node.body, loop_env if is_same_scope else closure_env, loop_env)
                else_env = env.copy()
                else_out = (
                    self._visit_body(node.orelse, else_env if is_same_scope else closure_env, else_env)
                    if node.orelse
                    else else_env
                )
                return _merge_scopes(
                    env, [loop_out, else_out], self.targets, self.prefixes, "conditional loop binding",
                )
            case ast.With() | ast.AsyncWith():
                for item in node.items:
                    self._visit_expr(item.context_expr, env)
                    if item.optional_vars is not None:
                        for name in assignment_names(item.optional_vars):
                            env[name] = _UNKNOWN
                return self._visit_body(node.body, env if is_same_scope else closure_env, env)
            case ast.Match():
                self._visit_expr(node.subject, env)
                branches = []
                for case in node.cases:
                    case_env = env.copy()
                    for name in _pattern_names(case.pattern):
                        case_env[name] = _UNKNOWN
                    if case.guard is not None:
                        self._visit_expr(case.guard, case_env)
                    case_closure = case_env if is_same_scope else closure_env
                    branches.append(self._visit_body(case.body, case_closure, case_env))
                return _merge_scopes(
                    env, branches, self.targets, self.prefixes, "conditional match binding",
                )
            case ast.Delete():
                for deleted in node.targets:
                    for name in assignment_names(deleted):
                        env.pop(name, None)
            case ast.Expr():
                self._visit_expr(node.value, env)
            case ast.Return() if node.value is not None:
                self._visit_expr(node.value, env)
            case ast.Raise():
                if node.exc is not None:
                    self._visit_expr(node.exc, env)
                if node.cause is not None:
                    self._visit_expr(node.cause, env)
            case ast.Assert():
                self._visit_expr(node.test, env)
                if node.msg is not None:
                    self._visit_expr(node.msg, env)
            case ast.Global(names=names):
                for name in names:
                    if (
                        is_same_scope
                        and name in env
                        and _is_relevant_binding(env[name], self.targets, self.prefixes)
                    ):
                        continue
            case ast.Nonlocal():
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
    prefixes = _prefixes_of(targets)

    trees: dict[str, ast.Module] = {}
    packages: dict[str, tuple[str, ...]] = {}
    module_exports: dict[str, dict[str, _Binding]] = {}
    for path in sorted_files:
        try:
            trees[path] = read_python(path, root / path).tree
        except SourceReadError as error:
            raise GateError(str(error)) from error
        package = imports.package(Path(path))
        packages[path] = package
        for module_name in identities.get(path, ()):
            module_exports[module_name] = _extract_module_exports(
                trees[path], module_name, package, targets, prefixes,
            )

    resolver = _ExportResolver(module_exports, targets)
    evidence: list[CallEvidence] = []
    for path in sorted_files:
        scanner = _FileScanner(path, packages[path], resolver)
        root_env: _ScopeMap = {}
        scanner._visit_body(trees[path].body, root_env, root_env)
        evidence.extend(scanner.evidence)
    return sorted(evidence)
