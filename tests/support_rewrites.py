"""Rewrite source fixtures in ways that keep the language's meaning."""

from __future__ import annotations

import ast
import keyword
import re
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from pathlib import Path

from quality_gate import shell_syntax
from quality_gate.json_input import JsonObject, JsonValue

type Rewriter = Callable[[str], str]


@dataclass(frozen=True)
class Rewrites:
    """Name the three meaning-preserving transformations of one language."""

    block: Rewriter
    layout: Rewriter
    rename_locals: Rewriter


@dataclass
class _PythonScope:
    kind: str
    parent: "_PythonScope | None" = None
    bindings: set[str] = field(default_factory=set)
    globals: set[str] = field(default_factory=set)
    nonlocals: set[str] = field(default_factory=set)
    renames: dict[str, str] = field(default_factory=dict)


def _target_names(target: ast.AST) -> list[str]:
    if isinstance(target, ast.Name):
        return [target.id]
    if isinstance(target, (ast.Tuple, ast.List, ast.Starred)):
        names: list[str] = []
        for child in ast.iter_child_nodes(target):
            names.extend(_target_names(child))
        return names
    return []


class _PythonLocals:
    """Compute the local bindings of each Python scope and their new names."""

    def __init__(self, source: str) -> None:
        self.text = source
        self.tree = ast.parse(source)
        self.node_scope: dict[int, _PythonScope] = {}
        self.scopes: list[_PythonScope] = []
        self.module = _PythonScope("module")
        self.scopes.append(self.module)
        self.node_scope[id(self.tree)] = self.module
        self._visit_scope(self.tree.body, self.module)
        self._assign_names()
        self.local_names = {name for scope in self.scopes for name in scope.renames}

    def _new_scope(self, kind: str, node: ast.AST, parent: _PythonScope) -> _PythonScope:
        scope = _PythonScope(kind, parent)
        self.scopes.append(scope)
        self.node_scope[id(node)] = scope
        return scope

    def _collect_arguments(self, arguments: ast.arguments, scope: _PythonScope) -> None:
        for item in (*arguments.posonlyargs, *arguments.args, *arguments.kwonlyargs,
                     arguments.vararg, arguments.kwarg):
            if item is not None:
                scope.bindings.add(item.arg)
                self.node_scope[id(item)] = scope

    def _scope_bindings(self, nodes: list[ast.stmt], scope: _PythonScope) -> None:
        def visit_expression(expression: ast.AST | None) -> None:
            if expression is None:
                return
            if isinstance(expression, ast.NamedExpr) and isinstance(expression.target, ast.Name):
                if self.node_scope.get(id(expression.target)) is scope:
                    scope.bindings.add(expression.target.id)
            if isinstance(expression, ast.Lambda):
                return
            for child in ast.iter_child_nodes(expression):
                visit_expression(child)

        def visit(item: ast.AST) -> None:
            if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
                return
            if isinstance(item, ast.ClassDef):
                return
            if isinstance(item, (ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp)):
                return
            if isinstance(item, ast.Global):
                scope.globals.update(item.names)
                return
            if isinstance(item, ast.Nonlocal):
                scope.nonlocals.update(item.names)
                return
            if isinstance(item, ast.Name) and isinstance(item.ctx, (ast.Store, ast.Del)):
                scope.bindings.add(item.id)
                return
            if isinstance(item, ast.NamedExpr) and isinstance(item.target, ast.Name):
                scope.bindings.add(item.target.id)
                return
            if isinstance(item, (ast.Import, ast.ImportFrom)):
                for alias in item.names:
                    if alias.name != "*":
                        scope.bindings.add(alias.asname or alias.name.split(".")[0])
                return
            if isinstance(item, ast.ExceptHandler):
                if item.type is not None:
                    visit_expression(item.type)
                for statement in item.body:
                    visit(statement)
                return
            if isinstance(item, ast.MatchAs):
                if item.pattern is not None:
                    visit(item.pattern)
                return
            if isinstance(item, ast.MatchStar):
                return
            if isinstance(item, ast.expr):
                visit_expression(item)
                return
            for child in ast.iter_child_nodes(item):
                if isinstance(child, ast.AST):
                    visit(child)

        for statement in nodes:
            visit(statement)

    def _visit_arguments(self, arguments: ast.arguments, scope: _PythonScope) -> None:
        for default in arguments.defaults:
            self._visit_expression(default, scope)
        for keyword_default in arguments.kw_defaults:
            self._visit_expression(keyword_default, scope)
        for item in (*arguments.posonlyargs, *arguments.args, *arguments.kwonlyargs,
                     arguments.vararg, arguments.kwarg):
            if item is not None:
                self.node_scope[id(item)] = scope
                self._visit_expression(item.annotation, scope)

    def _visit_scope(self, nodes: list[ast.stmt], scope: _PythonScope) -> None:
        for statement in nodes:
            self._visit_statement(statement, scope)

    def _visit_statement(self, node: ast.AST, scope: _PythonScope) -> None:
        self.node_scope[id(node)] = scope
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            for decorator in node.decorator_list:
                self._visit_expression(decorator, scope)
            self._visit_arguments(node.args, scope)
            self._visit_expression(node.returns, scope)
            child = self._new_scope("function", node, scope)
            self._collect_arguments(node.args, child)
            self._scope_bindings(node.body, child)
            self._visit_scope(node.body, child)
            return
        if isinstance(node, ast.ClassDef):
            for decorator in node.decorator_list:
                self._visit_expression(decorator, scope)
            for base in node.bases:
                self._visit_expression(base, scope)
            for item in node.keywords:
                self._visit_expression(item.value, scope)
            child = self._new_scope("class", node, scope)
            self._visit_scope(node.body, child)
            return
        if isinstance(node, ast.ExceptHandler):
            self._visit_expression(node.type, scope)
            for statement in node.body:
                self._visit_statement(statement, scope)
            return
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            return
        for descendant in ast.iter_child_nodes(node):
            if isinstance(descendant, ast.stmt):
                self._visit_statement(descendant, scope)
            elif isinstance(descendant, ast.expr):
                self._visit_expression(descendant, scope)
            elif isinstance(descendant, ast.AST):
                self._visit_statement(descendant, scope)

    def _visit_expression(self, node: ast.expr | None, scope: _PythonScope) -> None:
        if node is None:
            return
        self.node_scope[id(node)] = scope
        if isinstance(node, ast.Lambda):
            self._visit_arguments(node.args, scope)
            child = self._new_scope("lambda", node, scope)
            self._collect_arguments(node.args, child)
            self._scope_expression_bindings(node.body, child)
            self._visit_expression(node.body, child)
            return
        if isinstance(node, (ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp)):
            self._visit_comprehension(node, scope)
            return
        for descendant in ast.iter_child_nodes(node):
            if isinstance(descendant, ast.expr):
                self._visit_expression(descendant, scope)
            elif isinstance(descendant, ast.AST):
                self._visit_statement(descendant, scope)

    def _scope_expression_bindings(self, node: ast.AST, scope: _PythonScope) -> None:
        if isinstance(node, ast.NamedExpr) and isinstance(node.target, ast.Name):
            scope.bindings.add(node.target.id)
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)):
            return
        for child in ast.iter_child_nodes(node):
            self._scope_expression_bindings(child, scope)

    def _visit_comprehension(
        self, node: ast.ListComp | ast.SetComp | ast.DictComp | ast.GeneratorExp, scope: _PythonScope,
    ) -> None:
        child = self._new_scope("comprehension", node, scope)
        generators = node.generators
        if not generators:
            return
        self._visit_expression(generators[0].iter, scope)
        for index, generator in enumerate(generators):
            if index:
                self._visit_expression(generator.iter, child)
            child.bindings.update(_target_names(generator.target))
            for condition in generator.ifs:
                self._visit_expression(condition, child)
        if isinstance(node, ast.DictComp):
            self._visit_expression(node.key, child)
            self._visit_expression(node.value, child)
        else:
            self._visit_expression(node.elt, child)

    def _assign_names(self) -> None:
        identifiers = set(re.findall(r"[A-Za-z_][A-Za-z0-9_]*", self.text)) | set(keyword.kwlist)
        counter = 0
        for scope in self.scopes:
            if scope.kind not in ("function", "lambda", "comprehension"):
                continue
            excluded = scope.globals | scope.nonlocals
            for name in sorted(scope.bindings):
                if name in excluded or name == "_" or name.startswith("__"):
                    continue
                while True:
                    candidate = f"qg_local_{counter}"
                    counter += 1
                    if candidate not in identifiers:
                        identifiers.add(candidate)
                        break
                scope.renames[name] = candidate

    def _resolve_load(self, scope: _PythonScope, name: str) -> _PythonScope | None:
        current: _PythonScope | None = scope
        while current is not None:
            if current.kind in ("function", "lambda", "comprehension"):
                if name in current.globals:
                    return None
                if name in current.bindings:
                    return current
            current = current.parent
        return None

    def _resolve_store(self, scope: _PythonScope, name: str) -> _PythonScope | None:
        if scope.kind not in ("function", "lambda", "comprehension"):
            return None
        if name in scope.globals or name in scope.nonlocals:
            return None
        return scope if name in scope.bindings else None

    def _spans(self) -> list[tuple[int, int, int, int, str]]:
        spans: list[tuple[int, int, int, int, str]] = []
        for node in ast.walk(self.tree):
            scope = self.node_scope.get(id(node))
            if scope is None:
                continue
            if isinstance(node, ast.Name):
                target = (
                    self._resolve_load(scope, node.id)
                    if isinstance(node.ctx, ast.Load)
                    else self._resolve_store(scope, node.id)
                )
                if target is not None and node.id in target.renames and node.end_lineno is not None:
                    assert node.end_col_offset is not None
                    spans.append((
                        node.lineno, node.col_offset, node.end_lineno, node.end_col_offset,
                        target.renames[node.id],
                    ))
            elif isinstance(node, ast.arg) and node.arg in scope.renames:
                spans.append((
                    node.lineno, node.col_offset, node.lineno,
                    node.col_offset + len(node.arg.encode("utf-8")), scope.renames[node.arg],
                ))
        return spans

    def rewrite(self) -> str:
        encoded = self.text.encode("utf-8")
        lines = encoded.splitlines(keepends=True)
        starts: list[int] = []
        offset = 0
        for line in lines:
            starts.append(offset)
            offset += len(line)
        starts.append(offset)
        replacements: list[tuple[int, int, bytes]] = []
        for line1, column1, line2, column2, name in self._spans():
            begin = starts[line1 - 1] + column1
            end = starts[line2 - 1] + column2
            replacements.append((begin, end, name.encode("utf-8")))
        replacements.sort(reverse=True)
        for begin, end, encoded_name in replacements:
            encoded = encoded[:begin] + encoded_name + encoded[end:]
        return encoded.decode("utf-8")


@dataclass(frozen=True)
class _LispToken:
    kind: str
    text: str
    start: int
    end: int


@dataclass
class _LispNode:
    kind: str
    token: _LispToken | None = None
    items: list["_LispNode"] = field(default_factory=list)
    start: int = 0
    end: int = 0
    prefix: str = ""


def _lisp_tokens(source: str) -> list[_LispToken]:
    tokens: list[_LispToken] = []
    index = 0
    length = len(source)
    while index < length:
        char = source[index]
        if char in " \t\r\n\f":
            index += 1
            continue
        if char == ";":
            newline = source.find("\n", index)
            if newline < 0:
                break
            index = newline + 1
            continue
        if char == '"':
            cursor = index + 1
            while cursor < length:
                if source[cursor] == "\\":
                    cursor += 2
                    continue
                if source[cursor] == '"':
                    cursor += 1
                    break
                cursor += 1
            tokens.append(_LispToken("string", source[index:cursor], index, cursor))
            index = cursor
            continue
        if char == "#":
            if index + 1 < length and source[index + 1] == "'":
                tokens.append(_LispToken("prefix", "#'", index, index + 2))
                index += 2
                continue
            tokens.append(_LispToken("prefix", "#", index, index + 1))
            index += 1
            continue
        if char == "`":
            tokens.append(_LispToken("prefix", "`", index, index + 1))
            index += 1
            continue
        if char == ",":
            if index + 1 < length and source[index + 1] == "@":
                tokens.append(_LispToken("prefix", ",@", index, index + 2))
                index += 2
            else:
                tokens.append(_LispToken("prefix", ",", index, index + 1))
                index += 1
            continue
        if char == "'":
            tokens.append(_LispToken("prefix", "'", index, index + 1))
            index += 1
            continue
        if char in "()":
            tokens.append(_LispToken("open" if char == "(" else "close", char, index, index + 1))
            index += 1
            continue
        cursor = index
        while cursor < length and source[cursor] not in " \t\r\n\f()\"';`,":
            cursor += 1
        if cursor == index:
            cursor = index + 1
        tokens.append(_LispToken("atom", source[index:cursor], index, cursor))
        index = cursor
    return tokens


class _LispParser:
    """Parse enough Emacs Lisp to locate binding tokens and form spans."""

    def __init__(self, tokens: list[_LispToken]) -> None:
        self.tokens = tokens
        self.index = 0

    def parse_all(self) -> list[_LispNode]:
        nodes: list[_LispNode] = []
        while self.index < len(self.tokens):
            nodes.append(self.parse_one())
        return nodes

    def parse_one(self) -> _LispNode:
        token = self.tokens[self.index]
        if token.kind == "prefix":
            self.index += 1
            if self.index >= len(self.tokens):
                return _LispNode("atom", token, start=token.start, end=token.end)
            child = self.parse_one()
            return _LispNode("prefixed", None, [child], token.start, child.end, token.text)
        if token.kind == "open":
            self.index += 1
            children: list[_LispNode] = []
            while self.index < len(self.tokens) and self.tokens[self.index].kind != "close":
                children.append(self.parse_one())
            if self.index < len(self.tokens):
                self.index += 1
            final = self.tokens[self.index - 1].end if self.index else token.end
            return _LispNode("list", None, children, token.start, final)
        self.index += 1
        if token.kind == "string":
            return _LispNode("string", token, start=token.start, end=token.end)
        return _LispNode("atom", token, start=token.start, end=token.end)


def _atom_text(node: _LispNode | None) -> str | None:
    return node.token.text if node is not None and node.kind == "atom" and node.token is not None else None


def _is_keyword(symbol: str | None) -> bool:
    return (
        symbol is None or symbol.startswith(":") or symbol in {
            "nil", "t", "&optional", "&rest", "&key", "&body", "&allow-other-keys", "&aux", "&context",
        }
    )


class _LispLocals:
    """Rename local variables in Emacs Lisp forms while keeping source layout."""

    def __init__(self, source: str) -> None:
        self.source = source
        self.tokens = _lisp_tokens(source)
        self.forms = _LispParser(self.tokens).parse_all()
        self.used = {token.text for token in self.tokens if token.kind == "atom"}
        self.counter = 0
        self.replacements: dict[int, tuple[int, str]] = {}
        self.local_names: set[str] = set()

    def _fresh(self) -> str:
        while True:
            candidate = f"qg-local-{self.counter}"
            self.counter += 1
            if candidate not in self.used:
                self.used.add(candidate)
                return candidate

    def _new_environment(self, environment: dict[str, str], names: list[str]) -> dict[str, str]:
        result = dict(environment)
        for name in names:
            if not _is_keyword(name):
                self.local_names.add(name)
                result[name] = self._fresh()
        return result

    def _parameter_names(self, node: _LispNode) -> list[tuple[str, _LispToken]]:
        result: list[tuple[str, _LispToken]] = []
        if node.kind != "list":
            return result
        for item in node.items:
            if item.kind == "atom" and item.token is not None:
                symbol = item.token.text
                if not _is_keyword(symbol) and not symbol.startswith("&"):
                    result.append((symbol, item.token))
            elif item.kind == "list" and item.items:
                first = item.items[0]
                if first.kind == "atom" and first.token is not None:
                    symbol = first.token.text
                    if not _is_keyword(symbol) and not symbol.startswith("&"):
                        result.append((symbol, first.token))
        return result

    def _bindings(self, node: _LispNode) -> list[tuple[_LispNode, str | None]]:
        result: list[tuple[_LispNode, str | None]] = []
        if node.kind != "list":
            return result
        entries = node.items
        for entry in entries:
            if entry.kind == "atom":
                result.append((entry, _atom_text(entry)))
            elif entry.kind == "list":
                if entry.items and entry.items[0].kind == "list" and len(entry.items) == 1:
                    inner = entry.items[0]
                    result.append((inner, _atom_text(inner.items[0])))
                else:
                    result.append((entry, _atom_text(entry.items[0])))
        return result

    @staticmethod
    def _binding_initializer(node: _LispNode) -> _LispNode | None:
        if node.kind == "list" and len(node.items) > 1:
            return node.items[1]
        return None

    @staticmethod
    def _binding_token(node: _LispNode) -> _LispToken | None:
        if node.kind == "atom":
            return node.token
        if not node.items:
            return None
        first = node.items[0]
        if first.kind == "list" and first.items:
            return first.items[0].token
        return first.token

    def _collect_setq(self, node: _LispNode | None, names: set[str]) -> None:
        if node is None or node.kind in ("atom", "string"):
            return
        if node.kind == "prefixed":
            if node.prefix in (",", ",@"):
                for child in node.items:
                    self._collect_setq(child, names)
            return
        if not node.items:
            return
        head = _atom_text(node.items[0])
        if head in ("quote", "function"):
            return
        if head in ("setq", "setq-default", "setopt"):
            for index in range(1, len(node.items), 2):
                symbol = _atom_text(node.items[index])
                if symbol is not None and not _is_keyword(symbol):
                    names.add(symbol)
            for index in range(2, len(node.items), 2):
                self._collect_setq(node.items[index], names)
            return
        if head in ("let", "let*", "if-let", "if-let*", "when-let", "when-let*",
                    "and-let*", "pcase-let", "pcase-let*", "dlet"):
            if len(node.items) > 1:
                for binding, _name in self._bindings(node.items[1]):
                    self._collect_setq(self._binding_initializer(binding), names)
            for item in node.items[2:]:
                self._collect_setq(item, names)
            return
        if head in ("defun", "cl-defun", "defmacro", "cl-defmacro", "defsubst", "cl-defsubst", "lambda"):
            return
        if head in ("condition-case", "condition-case-unless-debug"):
            for item in node.items[3:]:
                self._collect_setq(item, names)
            return
        for item in node.items[1:]:
            self._collect_setq(item, names)

    def _emit_symbol(self, node: _LispNode, environment: dict[str, str]) -> None:
        if node.kind != "atom" or node.token is None:
            return
        symbol = node.token.text
        if symbol in environment and not _is_keyword(symbol):
            self.replacements[node.token.start] = (node.token.end, environment[symbol])

    def _emit_body(self, node: _LispNode | None, environment: dict[str, str]) -> None:
        if node is None:
            return
        if node.kind == "list" and node.items and _atom_text(node.items[0]) == "declare":
            return
        self._emit(node, environment)

    def _emit_function(self, node: _LispNode, environment: dict[str, str]) -> None:
        if len(node.items) < 3:
            return
        parameters = self._parameter_names(node.items[2])
        extra: set[str] = set()
        for body in node.items[3:]:
            self._collect_setq(body, extra)
        names = [name for name, _token in parameters]
        names.extend(sorted(extra - set(names)))
        child = self._new_environment(environment, names)
        for name, token in parameters:
            if name in child:
                self.replacements[token.start] = (token.end, child[name])
        for item in node.items[3:]:
            self._emit_body(item, child)

    def _emit(self, node: _LispNode | None, environment: dict[str, str]) -> None:
        if node is None:
            return
        if node.kind == "atom":
            self._emit_symbol(node, environment)
            return
        if node.kind == "string":
            return
        if node.kind == "prefixed":
            if node.prefix in (",", ",@"):
                for child in node.items:
                    self._emit(child, environment)
            return
        if not node.items:
            return
        head_text = _atom_text(node.items[0])
        if head_text in ("quote", "function"):
            return
        if head_text in ("defun", "cl-defun", "defmacro", "cl-defmacro", "defsubst",
                         "cl-defsubst", "cl-defgeneric", "cl-defmethod"):
            self._emit_function(node, environment)
            return
        if head_text == "lambda":
            if len(node.items) >= 2:
                parameters = self._parameter_names(node.items[1])
                child_environment = self._new_environment(
                    environment, [name for name, _token in parameters],
                )
                for name, token in parameters:
                    if name in child_environment:
                        self.replacements[token.start] = (token.end, child_environment[name])
                for item in node.items[2:]:
                    self._emit_body(item, child_environment)
            return
        if head_text in ("let", "let*", "if-let", "if-let*", "when-let", "when-let*",
                         "and-let*", "pcase-let", "pcase-let*", "dlet"):
            bindings = node.items[1] if len(node.items) > 1 else None
            sequential = head_text in ("let*", "if-let*", "when-let*", "and-let*", "pcase-let*")
            current = dict(environment)
            if bindings is not None:
                for binding, symbol in self._bindings(bindings):
                    initializer = self._binding_initializer(binding)
                    self._emit(initializer, current if sequential else environment)
                    if symbol is not None and not _is_keyword(symbol):
                        self.local_names.add(symbol)
                        fresh = self._fresh()
                        binding_token = self._binding_token(binding)
                        if binding_token is not None:
                            self.replacements[binding_token.start] = (binding_token.end, fresh)
                        current[symbol] = fresh
            for item in node.items[2:]:
                self._emit_body(item, current)
            return
        if head_text in ("setq", "setq-default", "setopt"):
            for index in range(1, len(node.items), 2):
                target = node.items[index]
                value = node.items[index + 1] if index + 1 < len(node.items) else None
                symbol = _atom_text(target)
                if symbol is not None and symbol in environment and target.token is not None:
                    self.replacements[target.token.start] = (target.token.end, environment[symbol])
                elif target.kind == "list":
                    self._emit(target, environment)
                self._emit(value, environment)
            return
        if head_text in ("condition-case", "condition-case-unless-debug"):
            if len(node.items) >= 2:
                binding = node.items[1]
                symbol = _atom_text(binding)
                child_environment = dict(environment)
                if symbol is not None and not _is_keyword(symbol) and binding.token is not None:
                    self.local_names.add(symbol)
                    fresh = self._fresh()
                    self.replacements[binding.token.start] = (binding.token.end, fresh)
                    child_environment[symbol] = fresh
                if len(node.items) >= 3:
                    self._emit(node.items[2], environment)
                for handler in node.items[3:]:
                    self._emit(handler, child_environment)
            return
        if head_text in ("dolist", "dotimes", "dolist-with-progress-reporter"):
            if len(node.items) >= 2 and node.items[1].kind == "list" and node.items[1].items:
                binding = node.items[1]
                variable = binding.items[0]
                symbol = _atom_text(variable)
                initializer = binding.items[1] if len(binding.items) > 1 else None
                child_environment = dict(environment)
                if symbol is not None and not _is_keyword(symbol) and variable.token is not None:
                    self.local_names.add(symbol)
                    fresh = self._fresh()
                    self.replacements[variable.token.start] = (variable.token.end, fresh)
                    child_environment[symbol] = fresh
                self._emit(initializer, environment)
                for item in node.items[2:]:
                    self._emit_body(item, child_environment)
            return
        if head_text == "cond":
            for clause in node.items[1:]:
                if clause.kind == "list" and clause.items:
                    self._emit(clause.items[0], environment)
                    for item in clause.items[1:]:
                        self._emit_body(item, environment)
            return
        if head_text in ("pcase", "pcase-exhaustive", "cl-case", "cl-ecase", "cl-typecase"):
            if len(node.items) >= 2:
                self._emit(node.items[1], environment)
            for clause in node.items[2:]:
                if clause.kind == "list" and clause.items:
                    for item in clause.items[1:]:
                        self._emit_body(item, environment)
            return
        for item in node.items[1:]:
            self._emit(item, environment)

    def rewrite(self) -> str:
        for form in self.forms:
            if form.kind != "list" or not form.items:
                self._emit(form, {})
                continue
            head = _atom_text(form.items[0])
            if head in ("defun", "cl-defun", "defmacro", "cl-defmacro", "defsubst",
                        "cl-defsubst", "cl-defgeneric", "cl-defmethod"):
                self._emit_function(form, {})
            else:
                self._emit(form, {})
        result = self.source
        for start in sorted(self.replacements, reverse=True):
            end, name = self.replacements[start]
            result = result[:start] + name + result[end:]
        return result


def _shell_parse(source: str) -> JsonObject:
    return shell_syntax.parse_shell(source.encode("utf-8"), "script.sh", lambda _node: {})


def _walk_mapping(node: JsonValue) -> Iterator[JsonObject]:
    if isinstance(node, dict):
        yield node
        for child in node.values():
            yield from _walk_mapping(child)
    elif isinstance(node, list):
        for child in node:
            yield from _walk_mapping(child)


def _mapping_field(node: JsonObject, key: str) -> JsonObject | None:
    value = node.get(key)
    return value if isinstance(value, dict) else None


def _offset(node: JsonObject | None) -> int | None:
    if node is None:
        return None
    value = node.get("Offset")
    return value if type(value) is int else None


def _name_span(name: JsonObject) -> tuple[int, int] | None:
    begin = _offset(_mapping_field(name, "ValuePos")) or _offset(_mapping_field(name, "Pos"))
    end = _offset(_mapping_field(name, "ValueEnd")) or _offset(_mapping_field(name, "End"))
    return (begin, end) if begin is not None and end is not None and begin < end else None


def _rename_shell(source: str) -> str:
    tree = _shell_parse(source)
    replacements: dict[int, tuple[int, str]] = {}
    used = set(re.findall(r"[A-Za-z_][A-Za-z0-9_]*", source))
    counter = 0

    def fresh() -> str:
        nonlocal counter
        while True:
            candidate = f"qg_local_{counter}"
            counter += 1
            if candidate not in used:
                used.add(candidate)
                return candidate

    functions = [node for node in _walk_mapping(tree) if node.get("Type") == "FuncDecl"]
    for function in functions:
        renames: dict[str, str] = {}
        nodes = list(_walk_mapping(function))
        for local in _shell_declarations(nodes):
            if local not in renames:
                renames[local] = fresh()
        if not renames:
            continue
        for node in nodes:
            name = _mapping_field(node, "Name")
            literal = name.get("Value") if name is not None else None
            if isinstance(literal, str) and literal in renames and name is not None:
                span = _name_span(name)
                if span is not None:
                    replacements[span[0]] = (span[1], renames[literal])
            if node.get("Type") == "ParamExp":
                parameter = _mapping_field(node, "Param")
                parameter_name = parameter.get("Value") if parameter is not None else None
                if isinstance(parameter_name, str) and parameter_name in renames and parameter is not None:
                    span = _name_span(parameter)
                    if span is not None:
                        replacements[span[0]] = (span[1], renames[parameter_name])
            if node.get("Type") == "WordIter":
                word = _mapping_field(node, "Name")
                parts = word.get("Parts") if word is not None else None
                if isinstance(parts, list):
                    for part in parts:
                        if not isinstance(part, dict):
                            continue
                        literal_part = part.get("Value")
                        if isinstance(literal_part, str) and literal_part in renames:
                            begin = _offset(_mapping_field(part, "ValuePos")) or _offset(
                                _mapping_field(part, "Pos")
                            )
                            end = _offset(_mapping_field(part, "ValueEnd")) or _offset(
                                _mapping_field(part, "End")
                            )
                            if begin is not None and end is not None:
                                replacements[begin] = (end, renames[literal_part])
    if not replacements:
        return source
    encoded = source.encode("utf-8")
    for start in sorted(replacements, reverse=True):
        end, replacement = replacements[start]
        encoded = encoded[:start] + replacement.encode("utf-8") + encoded[end:]
    return encoded.decode("utf-8")


def _layout_lines(source: str, starts: set[int], ends: set[int]) -> str:
    lines = source.splitlines(keepends=True)
    if not lines:
        return source
    output: list[str] = []
    for number, line in enumerate(lines, 1):
        if number in starts:
            output.append("\n")
        output.append(line if line.endswith("\n") else line + "\n")
        if number in ends:
            output.append("\n")
    output.append("\n")
    return "".join(output)


def _python_layout(source: str) -> str:
    tree = ast.parse(source)
    ends = {statement.end_lineno for statement in tree.body if statement.end_lineno is not None}
    result = _layout_lines(source, set(), ends)
    return result if source.startswith("#!") else "\n" + result


def _lisp_layout(source: str) -> str:
    tokens = _lisp_tokens(source)
    forms = _LispParser(tokens).parse_all()
    ends = {source.count("\n", 0, form.end) + 1 for form in forms}
    return _layout_lines(source, set(), ends)


def _shell_layout(source: str) -> str:
    tree = _shell_parse(source)
    starts: set[int] = set()
    ends: set[int] = set()
    statements = tree.get("Stmts")
    if isinstance(statements, list):
        for statement in statements:
            if not isinstance(statement, dict):
                continue
            position = _mapping_field(statement, "Pos")
            finish = _mapping_field(statement, "End")
            start_line = position.get("Line") if position is not None else None
            end_line = finish.get("Line") if finish is not None else None
            if type(start_line) is int and start_line > 1:
                starts.add(start_line)
            if type(end_line) is int:
                ends.add(end_line)
    return _layout_lines(source, starts, ends)


def _indent(text: str) -> str:
    return "".join(
        ("    " + line if line.strip() else line) for line in text.splitlines(keepends=True)
    )


def _python_block(source: str) -> str:
    tree = ast.parse(source)
    lines = source.splitlines(keepends=True)
    keep = 0
    body = tree.body
    if (
        body and isinstance(body[0], ast.Expr)
        and isinstance(body[0].value, ast.Constant) and isinstance(body[0].value.value, str)
    ):
        keep = 1
    while keep < len(body):
        candidate = body[keep]
        if not isinstance(candidate, ast.ImportFrom) or candidate.module != "__future__":
            break
        keep += 1
    if keep == len(body):
        prefix = ""
        rest = source
        if source.startswith("#!"):
            prefix, rest = lines[0], "".join(lines[1:])
        indented = _indent(rest)
        if not any(line.strip() and not line.lstrip().startswith("#") for line in rest.splitlines()):
            indented += "    pass\n"
        return prefix + "if True:\n" + indented
    next_statement = body[keep]
    start = next_statement.lineno
    if isinstance(next_statement, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
        decorators = next_statement.decorator_list
        if decorators:
            start = min([start, *(decorator.lineno for decorator in decorators)])
    prefix = "".join(lines[: start - 1])
    rest = "".join(lines[start - 1:])
    return prefix + "if True:\n" + _indent(rest)


def _lisp_block(source: str) -> str:
    lines = source.splitlines(keepends=True)
    start = 0
    while start < len(lines):
        stripped = lines[start].strip()
        if not stripped or stripped.startswith(";") or (start == 0 and lines[start].startswith("#!")):
            start += 1
        else:
            break
    end = len(lines)
    while end > start and (not lines[end - 1].strip() or lines[end - 1].lstrip().startswith(";")):
        end -= 1
    if start >= end:
        return source
    prefix = "".join(lines[:start])
    code = "".join(lines[start:end])
    suffix = "".join(lines[end:])
    if not code.endswith("\n"):
        code += "\n"
    return prefix + "(progn\n" + code + ")\n" + suffix


def _shell_block(source: str) -> str:
    lines = source.splitlines(keepends=True)
    if not lines:
        return source
    if lines[0].startswith("#!"):
        return lines[0] + "{\n" + "".join(lines[1:]) + "\n}\n"
    return "{\n" + source + "\n}\n"


def _blank_lines(source: str) -> str:
    if not source.strip():
        return source
    return "\n" + source if source.endswith("\n") else "\n" + source + "\n"


def _make_block(source: str) -> str:
    return "ifeq (1,1)\n" + source + ("" if source.endswith("\n") else "\n") + "endif\n"


def _yaml_block(source: str) -> str:
    return "---\n" + source


def _toml_block(source: str) -> str:
    return "[qg]\n" + source


def _identity(source: str) -> str:
    return source


def _shell_declarations(nodes: list[JsonObject]) -> set[str]:
    names: set[str] = set()
    for node in nodes:
        if node.get("Type") != "DeclClause":
            continue
        variant = _mapping_field(node, "Variant")
        variant_name = variant.get("Value") if variant is not None else None
        if variant_name not in ("local", "declare", "typeset"):
            continue
        arguments = node.get("Args")
        if not isinstance(arguments, list):
            continue
        for argument in arguments:
            if not isinstance(argument, dict):
                continue
            name = _mapping_field(argument, "Name")
            literal = name.get("Value") if name is not None else None
            if isinstance(literal, str):
                names.add(literal)
    return names


def _shell_local_names(source: str) -> set[str]:
    names: set[str] = set()
    for function in _walk_mapping(_shell_parse(source)):
        if function.get("Type") == "FuncDecl":
            names.update(_shell_declarations(list(_walk_mapping(function))))
    return names


def local_binding_names(language: str, source: str) -> set[str]:
    """Name the local bindings LANGUAGE recognizes in SOURCE."""
    if language == "python":
        return _PythonLocals(source).local_names
    if language == "lisp":
        locals_ = _LispLocals(source)
        locals_.rewrite()
        return locals_.local_names
    if language == "bash":
        return _shell_local_names(source)
    return set()


REWRITES: dict[str, Rewrites] = {
    "python": Rewrites(_python_block, _python_layout, lambda item: _PythonLocals(item).rewrite()),
    "lisp": Rewrites(_lisp_block, _lisp_layout, lambda item: _LispLocals(item).rewrite()),
    "bash": Rewrites(_shell_block, _shell_layout, _rename_shell),
    "make": Rewrites(_make_block, _blank_lines, _identity),
    "toml": Rewrites(_toml_block, _blank_lines, _identity),
    "yaml": Rewrites(_yaml_block, _blank_lines, _identity),
}

LANGUAGE_SUFFIXES: dict[str, tuple[str, ...]] = {
    "python": (".py",),
    "lisp": (".el",),
    "bash": (".sh", ".bash"),
    "make": ("Makefile", ".mk"),
    "toml": (".toml",),
    "yaml": (".yaml", ".yml"),
}


def rewrite_source(language: str, way: str, source: str) -> str:
    """Apply the named rewrite WAY of LANGUAGE to SOURCE."""
    rewrites = REWRITES[language]
    if way == "block":
        return rewrites.block(source)
    if way == "layout":
        return rewrites.layout(source)
    if way == "rename":
        return rewrites.rename_locals(source)
    raise ValueError(f"expected block, layout or rename, got {way!r}")


def source_language(path: str) -> str | None:
    """Name the rewrite language of PATH when it is a fixture source file."""
    name = Path(path).name
    if name == "quality-gate.toml" or name in {"README.md", ".gitignore"}:
        return None
    for language, suffixes in LANGUAGE_SUFFIXES.items():
        if any(name.endswith(suffix) for suffix in suffixes):
            return language
    return None
