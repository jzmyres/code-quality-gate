"""Measure Python comments, swallowed errors, and module dependencies."""
from __future__ import annotations

import argparse
import ast
import builtins
import copy
import importlib.util
import io
import itertools
import json
import keyword
import os.path
import re
import symtable
import sys
import time
import tokenize
from collections import Counter, defaultdict
from collections.abc import Callable, Collection, Iterable, Iterator, Mapping, Sequence
from collections.abc import Set as AbstractSet
from contextlib import contextmanager
from dataclasses import dataclass, field, replace
from enum import IntEnum
from fnmatch import fnmatchcase
from functools import cache, cached_property, partial, singledispatch
from importlib import import_module
from importlib.machinery import (
    BuiltinImporter,
    FileFinder,
    FrozenImporter,
    ModuleSpec,
    PathFinder,
    all_suffixes,
)
from inspect import Parameter, Signature, signature
from itertools import filterfalse
from operator import attrgetter
from pathlib import Path, PurePosixPath
from string import Formatter
from typing import ClassVar, NamedTuple, Protocol, TypeGuard, override, runtime_checkable

from . import comments, compat_shims, module_graph, names
from . import python_tests, swallowed_errors, untyped_interior
from . import speculative_generality as generality
from .adapter_core import AdapterContext
from .definition_identity import Definition, distinguish
from .files import DynamicEvaluation, InventoryClasses, ReadRecord, SourceLanguage
from .run_state import current_inventory
from .graph_evidence import DependencyEvidence, ImportBinding, SourceReadError, UnresolvedDiagnostic
from .json_input import JsonObject, JsonValue, array_of, load_json, mapping
from .file_reads import FilePattern, FileRead
from .languages import (
    CallSite,
    CohortResult,
    FileIndex,
    FunctionShape,
    Mutants,
    Mutation,
    MutationAttempt,
    MutationRunner,
    MutationSuite,
    Owner,
    ShapeSources,
    Suppressions,
    Surface,
    VariantShapes,
    Wrapper,
)
from .lint import (
    RUFF_FLOOR_LIMITS,
    RUFF_FLOOR_RULES,
    RUFF_LINE_LENGTH,
    RUFF_MAX_ARGS,
    RUFF_MAX_LINE_LENGTH,
    Diagnostic,
    LintSpec,
    LintToolError,
    ruff_limits,
    validate_ruff_config,
)
from .module_graph import (
    Edge,
    GraphRows,
    GraphSource,
    UnresolvedReference,
    measured_path,
    unresolved,
)
from .python_graph import PythonImports, callee_parts, parse_source as parse_source
from .policy import AdapterSpec, CheckDef, GateError, PolicyTable, RawTable, UnsupportedError
from .python_crap import (
    TYPING_MODULES,
    TYPING_PROTOCOL,
    boolean_tables,
    called_name,
    code_body,
    cyclomatic_complexity,
    function_tables,
    function_identity,
    is_docstring,
    is_overload,
    literal_flags,
    overload_bindings,
    start_line,
)
from .python_data import DataScope, binding_name
from .python_syntax import (
    AstWalker,
    DICT_GET,
    EXPORT_LIST,
    PYTHON_EVALUATORS,
    PYTHON_NAMESPACE_FIELDS,
    SUBPROCESS_LAUNCHES,
    NodeHandlers,
    PythonImports as ScopedImports,
    assignment_names,
    declared_exports,
    read_python,
    syntax_handlers,
)
from .runner import ExecutionOutcome, ProcessSupervisor, RunLimits, RunResult, Workers, CheckDeadline, run
from .runner import Scratch, copy_environment, environment_option
from .launches import ContractLookup, Entry, Launch, Words, command_entries
from .static_findings import DIAGNOSTIC_CODE_FIELD
from .tools import python_argument_start, python_tool_args, tool_binary, tool_cache_dir


NOQA = re.compile(r"#\s*noqa\b", re.IGNORECASE)
FILE_NOQA = re.compile(
    r"#\s*(?:ruff|flake8)\s*:\s*(?i:noqa)"
    r"(?:\s*:\s*[A-Z]+[0-9]+(?:[\s,]+[A-Z]+[0-9]+)*"
    r"|(?=$|#|\s+(?:$|[^\s:])))"
)
FLAKE8_FILE_NOQA = re.compile(r"# flake8[:=]\s*noqa", re.IGNORECASE)
FILE_IGNORE = re.compile(
    r"#\s*ruff\s*:\s*file-ignore\s*\[\s*"
    r"[A-Za-z][A-Za-z0-9-]*(?:\s*,\s*[A-Za-z][A-Za-z0-9-]*)*\s*,?\s*\]"
)
ISORT_FILE_SKIP = re.compile(r"isort: ?skip_file")


def _file_suppression_matches(token: tokenize.TokenInfo) -> list[re.Match[str]]:
    matches = list(ISORT_FILE_SKIP.finditer(token.string))
    if token.line[:token.start[1]].strip():
        return matches
    file_noqa = {
        match.start(): match
        for match in (FLAKE8_FILE_NOQA.match(token.string), FILE_NOQA.search(token.string))
        if match is not None
    }
    matches.extend(file_noqa.values())
    if token.start[1] == 0:
        file_ignore = FILE_IGNORE.match(token.string)
        if file_ignore is not None:
            matches.append(file_ignore)
    return sorted(matches, key=lambda match: match.start())


_EVALUATOR_HINT = re.compile(rb"\b(?:eval|exec)\b")


def _builtin_modules(nodes: list[ast.AST]) -> set[str]:
    """Return each name that the file gives the builtins module."""
    return {"__builtins__"} | {
        alias.asname or alias.name for node in nodes if isinstance(node, ast.Import)
        for alias in node.names if alias.name == builtins.__name__
    }


def _rebound_evaluators(nodes: list[ast.AST]) -> frozenset[str]:
    """Return the evaluator names the file binds itself, whose reads need not be the builtin."""
    return PYTHON_EVALUATORS & {
        node.id if isinstance(node, ast.Name) else node.arg for node in nodes
        if isinstance(node, ast.arg) or (isinstance(node, ast.Name) and not isinstance(node.ctx, ast.Load))
    }


def _evaluators(node: ast.AST, modules: set[str], reads: frozenset[str]) -> frozenset[str]:
    """Name the builtin evaluators NODE refers to; READS are those whose bare name is the builtin."""
    if isinstance(node, ast.Name):
        return reads & {node.id}
    names: list[str] = []
    match node:
        case ast.Call(func=ast.Name(id=name)):
            names = [name]
        case ast.Attribute(attr=name, value=ast.Name(id=module)) if module in modules:
            names = [name]
        case ast.ImportFrom(module=builtins.__name__, names=aliases):
            names = [alias.name for alias in aliases]
    return PYTHON_EVALUATORS.intersection(names)


def _python_dynamic_file(source: Path, path: str) -> list[DynamicEvaluation]:
    content = ReadRecord.current().source_bytes(source)
    if content.isascii() and _EVALUATOR_HINT.search(content) is None:
        return []
    nodes = list(ast.walk(read_python(path, content).tree))
    modules, reads = _builtin_modules(nodes), PYTHON_EVALUATORS - _rebound_evaluators(nodes)
    return sorted({
        DynamicEvaluation(path, node.lineno, name)
        for node in nodes if isinstance(node, (ast.expr, ast.stmt))
        for name in _evaluators(node, modules, reads)
    })


def measure_dynamic_evaluations(root: Path, files: list[str]) -> list[DynamicEvaluation]:
    """Find each place where Python calls, reads or imports the eval and exec builtins."""
    return [row for path in sorted(files) for row in _python_dynamic_file(root / path, path)]


def measure_suppressions(
    relative: str, source: str
) -> Suppressions:
    """Read the line and file-wide lint suppressions in one Python file."""
    lines: list[int] = []
    file_suppressions: list[tuple[int, str]] = []
    try:
        tokens = tokenize.generate_tokens(io.StringIO(source).readline)
        for token in tokens:
            if token.type != tokenize.COMMENT:
                continue
            line = token.start[0]
            if NOQA.search(token.string) is not None:
                lines.append(line)
            file_suppressions.extend((line, match.group()) for match in _file_suppression_matches(token))
    except (tokenize.TokenError, SyntaxError) as error:
        raise GateError(f"cannot tokenize {relative}: {error}") from error
    return lines, file_suppressions


def _ruff_diagnostic(row: JsonObject, paths: dict[Path, str]) -> Diagnostic:
    fields = row.get("filename"), row.get("location"), row.get(DIAGNOSTIC_CODE_FIELD), row.get("message")
    match fields:
        case str(filename), {"row": line}, str(rule), str(message) if (
            rule and message and type(line) is int and line > 0
        ):
            path = paths.get(Path(filename))
            if path is not None:
                return Diagnostic(path, line, rule, message, catalog_rule="ruff")
    raise ValueError("invalid Ruff diagnostic")


_RUFF_FLOOR = (
    f"--select={','.join(RUFF_FLOOR_RULES)}",
    "--config=lint.per-file-ignores={}",
    "--no-force-exclude",
    "--no-preview",
)


def _ruff_config(root: Path, spec: LintSpec) -> tuple[tuple[str, ...], RawTable]:
    """Select the check's Ruff configuration and settings, or Ruff's built-ins without the default file."""
    if spec.ruff_config is None and not os.path.lexists(root / spec.ruff_path):
        return ("--isolated",), {}
    return ("--config", spec.ruff_path), validate_ruff_config(root, spec.ruff_path)


def _run_ruff(root: Path, files: list[str], command: tuple[str, ...], budget_seconds: int) -> RunResult:
    child = run([*command, "--output-format", "json", "--", *files],
                cwd=root, limits=RunLimits(budget_seconds=budget_seconds, capture_limit=None))
    if child.execution != ExecutionOutcome.COMPLETED or child.returncode not in (0, 1):
        status = f"{child.execution}, exit {child.returncode}"
        details = child.error or child.stderr_text.strip()
        raise ValueError(f"{status}: {details}")
    return child


def _ruff_report(child: RunResult, paths: dict[Path, str]) -> list[Diagnostic]:
    rows = load_json(child.stdout.decode("utf-8"))
    if not isinstance(rows, list) or bool(rows) != (child.returncode == 1):
        raise ValueError("expected complete Ruff JSON matching the exit status")
    return [_ruff_diagnostic(row if isinstance(row, dict) else {}, paths) for row in rows]


def measure_lint(root: Path, files: list[str], spec: LintSpec) -> list[Diagnostic]:
    """Run pinned Ruff with the consumer's rules and with the gate's floor, and join the diagnostics."""
    for path in files:
        read_python(path, root / path)
    CheckDeadline.mark("Ruff lint command")
    paths = {root / path: path for path in files}
    try:
        ruff = str(tool_binary("ruff"))
        config, settings = _ruff_config(root, spec)
        limits = ruff_limits(settings)
        line_standard = RUFF_FLOOR_LIMITS[RUFF_LINE_LENGTH]
        arguments_standard = RUFF_FLOOR_LIMITS[RUFF_MAX_ARGS]
        line = min(
            limits.get(RUFF_MAX_LINE_LENGTH, limits.get(RUFF_LINE_LENGTH, line_standard)),
            line_standard,
        )
        arguments = min(limits.get(RUFF_MAX_ARGS, arguments_standard), arguments_standard)
        floor_limits = (
            f"--line-length={line}",
            f"--config=lint.{RUFF_MAX_LINE_LENGTH}={line}",
            f"--config=lint.{RUFF_MAX_ARGS}={arguments}",
        )
        command = (ruff, "check", "--no-cache", "--no-fix", "--no-fix-only", *config)
        configured, floor = (
            Counter(_ruff_report(_run_ruff(root, files, command + rules, spec.budget_seconds), paths))
            for rules in ((), (*_RUFF_FLOOR, *floor_limits))
        )
    except (GateError, ValueError) as error:
        raise LintToolError("Ruff", files, str(error)) from error
    return list((configured | floor).elements())


_Function = ast.FunctionDef | ast.AsyncFunctionDef
_SeenBinding = tuple["_GeneralityScope", int]
_SeenName = tuple["_GeneralityScope", str]


def _annotations(tree: ast.Module) -> Iterator[tuple[str, ast.expr, ast.expr | None]]:
    for node in ast.walk(tree):
        match node:
            case ast.arg(arg=name, annotation=ast.expr() as annotation):
                yield name, annotation, None
            case (ast.FunctionDef(name=name, returns=ast.expr() as annotation)
                  | ast.AsyncFunctionDef(name=name, returns=ast.expr() as annotation)):
                yield f"{name} return", annotation, None
            case ast.AnnAssign(target=target, annotation=annotation, value=value):
                yield ast.unparse(target), annotation, value


def _type_aliases(tree: ast.Module) -> Iterator[tuple[str, ast.expr, ast.expr | None]]:
    for node in ast.walk(tree):
        match node:
            case ast.AnnAssign(target=ast.Name(id=name), annotation=kind, value=ast.expr() as value) if (
                _annotation_names(kind, _ALIAS_NAMES)
            ):
                yield name, value, None
            case ast.TypeAlias(name=ast.Name(id=name), value=value):
                yield name, value, None
            case ast.Assign(targets=[ast.Name(id=name)], value=ast.Subscript() | ast.BinOp() as value):
                yield name, value, None


def _annotation_expression(annotation: ast.expr) -> ast.expr:
    if isinstance(annotation, ast.Constant) and isinstance(annotation.value, str):
        try:
            return ast.parse(annotation.value, mode="eval").body
        except SyntaxError:
            return annotation
    return annotation


_SCALAR_CONVERSIONS = frozenset({"bool", "bytes", "float", "int", str.__name__})
_FROZENSET_NAME = builtins.frozenset.__name__
_ALIAS_NAMES = frozenset({"TypeAlias"})
_TYPE_MODULES = frozenset({
    *TYPING_MODULES, argparse.__name__, builtins.__name__, "collections", "collections.abc",
})
_UNTYPED_NAMES = frozenset({"object", "Any"})
_UNPROVEN_NAMES = _UNTYPED_NAMES | frozenset({
    "Collection", "Iterable", "Mapping", "MutableMapping", "MutableSequence", "Namespace", "Sequence",
    "Set", "deque", "dict", "frozenset", "list", "set", "tuple",
})
_TYPE_GUARDS = frozenset({"TypeGuard", "TypeIs"})
_MEMBER_FORMS = {
    **dict.fromkeys(("frozenset", "list", "set", "tuple"), ("{}",)),
    "dict": ("{}.values()", "{}.items()"),
}
_BLOCK_WRAPPERS = (ast.If, ast.Try, ast.With, ast.AsyncWith)
_EXIT_STATEMENTS = (ast.Return, ast.Raise, ast.Break, ast.Continue)


def _annotation_names(annotation: ast.expr, names: frozenset[str]) -> bool:
    expression = _annotation_expression(annotation)
    return any(
        (isinstance(node, ast.Name) and node.id in names)
        or (
            isinstance(node, ast.Attribute) and node.attr in names
            and ast.unparse(node.value) in _TYPE_MODULES
        )
        for node in ast.walk(expression)
    )


def _typeguard_names(tree: ast.Module) -> frozenset[str]:
    guards: set[str] = set()
    for node in ast.walk(tree):
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) or node.returns is None:
            continue
        if _annotation_names(node.returns, _UNTYPED_NAMES):
            continue
        if _annotation_names(node.returns, _TYPE_GUARDS):
            guards.add(node.name)
    return frozenset(guards)


def _is_name(expression: ast.expr, name: str) -> bool:
    return isinstance(expression, ast.Name) and expression.id == name


def _uses_name(node: ast.AST, name: str) -> bool:
    return any(
        isinstance(child, ast.Name) and isinstance(child.ctx, ast.Load) and child.id == name
        for child in ast.walk(node)
    )


def _named_builtin(func: ast.expr, name: str) -> bool:
    match func:
        case ast.Name(id=identifier):
            return identifier == name
        case ast.Attribute(value=ast.Name(id="builtins"), attr=attribute):
            return attribute == name
    return False


def _match_constrained(pattern: ast.pattern, proven: frozenset[str]) -> bool:
    match pattern:
        case ast.MatchAs() | ast.MatchStar():
            return _capture_constrained(pattern, proven)
        case ast.MatchMapping(rest=str() as rest) if rest not in proven:
            return False
        case ast.MatchClass(cls=cls, patterns=positional, kwd_patterns=keywords):
            return _class_constrained(cls, [*positional, *keywords], proven)
        case ast.MatchMapping(patterns=patterns) | ast.MatchSequence(patterns=patterns) | ast.MatchOr(
            patterns=patterns,
        ):
            return _patterns_constrained(patterns, proven)
    return True


def _capture_constrained(pattern: ast.MatchAs | ast.MatchStar, proven: frozenset[str]) -> bool:
    if pattern.name is not None and pattern.name in proven:
        return True
    inner = pattern.pattern if isinstance(pattern, ast.MatchAs) else None
    return inner is not None and _match_constrained(inner, proven)


def _class_constrained(cls: ast.expr, patterns: Sequence[ast.pattern], proven: frozenset[str]) -> bool:
    if isinstance(cls, ast.Name) and cls.id in _SCALAR_CONVERSIONS:
        return True
    if patterns:
        return _patterns_constrained(patterns, proven)
    return not _annotation_names(cls, _UNPROVEN_NAMES)


def _patterns_constrained(patterns: Sequence[ast.pattern], proven: frozenset[str]) -> bool:
    return bool(patterns) and all(_match_constrained(pattern, proven) for pattern in patterns)


def _untyped_captures(pattern: ast.AST, proven: frozenset[str]) -> Iterator[str]:
    match pattern:
        case ast.MatchClass(cls=ast.Name(id=name)) if name in _SCALAR_CONVERSIONS:
            return
        case ast.MatchAs(name=str() as name) | ast.MatchStar(name=str() as name) as capture:
            if not _match_constrained(capture, proven):
                yield name
        case ast.MatchMapping(rest=str() as name) if name not in proven:
            yield name
    for child in ast.iter_child_nodes(pattern):
        yield from _untyped_captures(child, proven)


def _guarded_captures(case: ast.match_case, typeguards: frozenset[str]) -> frozenset[str]:
    guard = case.guard
    if guard is None:
        return frozenset()
    return frozenset(
        name for name in _untyped_captures(case.pattern, frozenset())
        if _guard_direction(guard, name, typeguards, positive=True)
    )


def _is_catchall_case(case: ast.match_case) -> bool:
    return case.guard is None and isinstance(case.pattern, ast.MatchAs) and case.pattern.pattern is None


def _is_concrete_isinstance(call: ast.Call, name: str) -> bool:
    return (
        _named_builtin(call.func, "isinstance")
        and len(call.args) == 2
        and not call.keywords
        and _is_name(call.args[0], name)
        and not _annotation_names(call.args[1], _UNPROVEN_NAMES)
    )


def _is_typeguard_call(call: ast.Call, name: str, typeguards: frozenset[str]) -> bool:
    return (
        isinstance(call.func, ast.Name)
        and call.func.id in typeguards
        and bool(call.args)
        and _is_name(call.args[0], name)
    )


def _is_type_call(expression: ast.expr, name: str) -> bool:
    return (
        isinstance(expression, ast.Call)
        and _named_builtin(expression.func, "type")
        and len(expression.args) == 1
        and not expression.keywords
        and _is_name(expression.args[0], name)
    )


def _type_compare_kind(expression: ast.Compare, name: str) -> str | None:
    if len(expression.ops) != 1:
        return None
    left, right = expression.left, expression.comparators[0]
    subject, target = (left, right) if _is_type_call(left, name) else (right, left)
    if not _is_type_call(subject, name) or _annotation_names(target, _UNPROVEN_NAMES):
        return None
    return _COMPARE_KINDS.get(type(expression.ops[0]))


_COMPARE_KINDS: dict[type[ast.cmpop], str] = {
    ast.Is: "positive",
    ast.Eq: "positive",
    ast.IsNot: "negative",
    ast.NotEq: "negative",
}


def _constant_bool_compare(expression: ast.Compare) -> tuple[ast.expr, bool] | None:
    if len(expression.ops) != 1 or not isinstance(expression.ops[0], (ast.Eq, ast.Is)):
        return None
    right = expression.comparators[0]
    if isinstance(right, ast.Constant) and isinstance(right.value, bool):
        return expression.left, right.value
    return None


def _compare_guard(
    compare: ast.Compare, name: str, typeguards: frozenset[str], *, positive: bool,
) -> bool:
    kind = _type_compare_kind(compare, name)
    if kind is not None:
        return kind == ("positive" if positive else "negative")
    constant = _constant_bool_compare(compare)
    if constant is None:
        return False
    return _guard_direction(constant[0], name, typeguards, positive=positive == constant[1])


def _short_circuit_guard(
    values: Sequence[ast.expr], name: str, typeguards: frozenset[str], *, positive: bool,
) -> bool:
    for index, operand in enumerate(values):
        if _guard_direction(operand, name, typeguards, positive=positive) or _container_proven(
            values[index:index + 2], name, typeguards, positive=positive,
        ):
            return True
        if _uses_name(operand, name):
            return False
    return False


def _container_proven(
    operands: Sequence[ast.expr], name: str, typeguards: frozenset[str], *, positive: bool,
) -> bool:
    calls = operands if positive else [
        operand.operand for operand in operands
        if isinstance(operand, ast.UnaryOp) and isinstance(operand.op, ast.Not)
    ]
    return len(calls) == 2 and _members_proven(calls[1], _container_members(calls[0], name), typeguards)


def _container_members(call: ast.expr, name: str) -> tuple[str, ...]:
    match call:
        case ast.Call(func=func, args=[ast.Name(id=subject), ast.Name(id=container)], keywords=[]) if (
            subject == name and _named_builtin(func, "isinstance")
        ):
            return tuple(form.format(name) for form in _MEMBER_FORMS.get(container, ()))
    return ()


def _members_proven(call: ast.expr, members: tuple[str, ...], typeguards: frozenset[str]) -> bool:
    match call:
        case ast.Call(func=func, args=[ast.GeneratorExp(elt=guard, generators=[
            ast.comprehension(target=target, iter=source, ifs=[]),
        ])], keywords=[]) if _named_builtin(func, "all") and ast.unparse(source) in members:
            names = [node.id for node in ast.walk(target) if isinstance(node, ast.Name)]
            return all(_guard_direction(guard, name, typeguards, positive=True) for name in names)
    return False


def _boolop_guard(
    operator: ast.boolop, values: Sequence[ast.expr], name: str, typeguards: frozenset[str],
    *, positive: bool,
) -> bool:
    short_circuit = isinstance(operator, ast.And) if positive else isinstance(operator, ast.Or)
    if short_circuit:
        return _short_circuit_guard(values, name, typeguards, positive=positive)
    return all(_guard_direction(operand, name, typeguards, positive=positive) for operand in values)


def _guard_direction(
    expression: ast.expr, name: str, typeguards: frozenset[str], *, positive: bool,
) -> bool:
    match expression:
        case ast.Call() as call if positive:
            return _is_concrete_isinstance(call, name) or _is_typeguard_call(call, name, typeguards)
        case ast.UnaryOp(op=ast.Not(), operand=operand):
            return _guard_direction(operand, name, typeguards, positive=not positive)
        case ast.Compare() as compare:
            return _compare_guard(compare, name, typeguards, positive=positive)
        case ast.BoolOp(op=operator, values=values):
            return _boolop_guard(operator, values, name, typeguards, positive=positive)
    return False


def _stmts_always_exit(stmts: Sequence[ast.stmt]) -> bool:
    return bool(stmts) and isinstance(stmts[-1], _EXIT_STATEMENTS)


def _check_assert(
    statement: ast.Assert, name: str, typeguards: frozenset[str],
) -> tuple[bool, bool] | None:
    if _guard_direction(statement.test, name, typeguards, positive=True):
        return True, True
    if _uses_name(statement.test, name) or (
        statement.msg is not None and _uses_name(statement.msg, name)
    ):
        return False, False
    return None


@dataclass(frozen=True)
class _ValidationFlow:
    name: str
    typeguards: frozenset[str]
    validated: bool = False
    allow_raise_exit: bool = False

    def with_state(
        self, *, validated: bool | None = None, allow_raise_exit: bool | None = None,
    ) -> _ValidationFlow:
        return _ValidationFlow(
            self.name,
            self.typeguards,
            self.validated if validated is None else validated,
            self.allow_raise_exit if allow_raise_exit is None else allow_raise_exit,
        )

    def check(
        self, stmts: Sequence[ast.stmt], continuations: tuple[Sequence[ast.stmt], ...],
    ) -> tuple[bool, bool]:
        if self.validated:
            return True, True
        if not stmts:
            return (
                self.check(continuations[0], continuations[1:])
                if continuations else (True, False)
            )
        statement, rest = stmts[0], stmts[1:]
        if isinstance(statement, ast.Raise):
            return True, self.allow_raise_exit
        verdict = self._statement(statement, rest, continuations)
        return self.check(rest, continuations) if verdict is None else verdict

    def _statement(
        self, statement: ast.stmt, rest: Sequence[ast.stmt],
        continuations: tuple[Sequence[ast.stmt], ...],
    ) -> tuple[bool, bool] | None:
        if isinstance(statement, ast.Assert):
            return _check_assert(statement, self.name, self.typeguards)
        if isinstance(statement, ast.If):
            return self._if(statement, rest, continuations)
        if isinstance(statement, ast.Match):
            return self._match(statement, rest, continuations)
        return (False, False) if _uses_name(statement, self.name) else None

    def _branch(
        self, branch: Sequence[ast.stmt], after: tuple[Sequence[ast.stmt], ...],
        *, validated: bool | None = None, allow_raise_exit: bool | None = None,
    ) -> tuple[bool, bool]:
        next_after = () if _stmts_always_exit(branch) else after
        return self.with_state(validated=validated, allow_raise_exit=allow_raise_exit).check(
            branch, next_after,
        )

    def _if_unvalidated(
        self, statement: ast.If, after: tuple[Sequence[ast.stmt], ...],
    ) -> tuple[bool, bool]:
        if _uses_name(statement.test, self.name):
            return False, False
        body_ok, body_seen = self._branch(statement.body, after, validated=False)
        else_ok, else_seen = self._branch(statement.orelse, after, validated=False)
        return body_ok and else_ok, body_seen or else_seen

    def _if_positive(
        self, statement: ast.If, rest: Sequence[ast.stmt],
        continuations: tuple[Sequence[ast.stmt], ...],
    ) -> tuple[bool, bool]:
        after = (rest, *continuations)
        body_ok, _ = self._branch(statement.body, after, validated=True, allow_raise_exit=True)
        if statement.orelse:
            else_ok, _ = self._branch(statement.orelse, after, validated=False, allow_raise_exit=True)
            return body_ok and else_ok, True
        raise_exit = True if _stmts_always_exit(statement.body) else self.allow_raise_exit
        rest_ok, _ = self.with_state(validated=False, allow_raise_exit=raise_exit).check(
            rest, continuations,
        )
        return body_ok and rest_ok, True

    def _if(
        self, statement: ast.If, rest: Sequence[ast.stmt],
        continuations: tuple[Sequence[ast.stmt], ...],
    ) -> tuple[bool, bool]:
        if _guard_direction(statement.test, self.name, self.typeguards, positive=True):
            return self._if_positive(statement, rest, continuations)
        if not _guard_direction(statement.test, self.name, self.typeguards, positive=False):
            return self._if_unvalidated(statement, (rest, *continuations))
        after = (rest, *continuations)
        body_ok, _ = self._branch(statement.body, after, validated=False, allow_raise_exit=True)
        if _stmts_always_exit(statement.body):
            return body_ok, True
        else_ok, _ = self._branch(statement.orelse, after, validated=True, allow_raise_exit=True)
        return body_ok and else_ok, True

    def _match_cases(
        self, cases: Sequence[ast.match_case], after: tuple[Sequence[ast.stmt], ...],
    ) -> tuple[bool, bool]:
        saw = False
        for case in cases:
            proven = _guarded_captures(case, self.typeguards)
            constrained = _match_constrained(case.pattern, proven)
            saw = saw or constrained
            untyped = set(_untyped_captures(case.pattern, proven))
            if not constrained:
                untyped.add(self.name)
            if not all(replace(self, name=name)._untyped_case(case, after) for name in untyped):
                return False, False
        return True, saw

    def _untyped_case(self, case: ast.match_case, after: tuple[Sequence[ast.stmt], ...]) -> bool:
        if case.guard is not None and _uses_name(case.guard, self.name):
            return False
        return self._branch(case.body, after, validated=False, allow_raise_exit=True)[0]

    def _match(
        self, statement: ast.Match, rest: Sequence[ast.stmt],
        continuations: tuple[Sequence[ast.stmt], ...],
    ) -> tuple[bool, bool]:
        if not _is_name(statement.subject, self.name):
            return self._match_other(statement, (rest, *continuations))
        return self.check_cases(statement, rest, continuations)

    def check_cases(
        self, statement: ast.Match, rest: Sequence[ast.stmt],
        continuations: tuple[Sequence[ast.stmt], ...],
    ) -> tuple[bool, bool]:
        after = (rest, *continuations)
        ok, saw = self._match_cases(statement.cases, after)
        if not ok or any(_is_catchall_case(case) for case in statement.cases):
            return ok, saw
        rest_ok, _ = self.with_state(validated=False, allow_raise_exit=True).check(rest, continuations)
        return rest_ok, saw

    def _match_other(
        self, statement: ast.Match, after: tuple[Sequence[ast.stmt], ...],
    ) -> tuple[bool, bool]:
        if _uses_name(statement.subject, self.name):
            return False, False
        results = [self._branch(case.body, after, validated=False) for case in statement.cases]
        return all(ok for ok, _ in results), any(seen for _, seen in results)


def _enclosing_function(
    node: ast.AST, parents: dict[ast.AST, ast.AST],
) -> _Function | None:
    current: ast.AST = node
    while (parent := parents.get(current)) is not None:
        if isinstance(parent, (ast.FunctionDef, ast.AsyncFunctionDef)):
            return parent
        current = parent
    return None


def _statement_for(node: ast.AST, parents: dict[ast.AST, ast.AST]) -> ast.stmt | None:
    current: ast.AST = node
    while (parent := parents.get(current)) is not None:
        if isinstance(parent, ast.stmt):
            return parent
        current = parent
    return None


def _wrapper_rest(parent: ast.AST, current: ast.AST) -> list[Sequence[ast.stmt]]:
    if not isinstance(parent, (ast.FunctionDef, ast.AsyncFunctionDef, *_BLOCK_WRAPPERS)):
        return []
    blocks = [parent.body]
    if isinstance(parent, (ast.If, ast.Try)):
        blocks.append(parent.orelse)
    return [
        block[block.index(current) + 1:] for block in blocks
        if isinstance(current, ast.stmt) and current in block
    ]


def _try_handlers_safe(statement: ast.Try, name: str) -> bool:
    return not any(
        _uses_name(handler, name) and not isinstance(handler.body[-1], ast.Raise)
        for handler in statement.handlers
    )


def _step_continuations(
    parent: ast.AST, current: ast.AST, name: str, scope: _Function,
) -> tuple[bool, list[Sequence[ast.stmt]]]:
    items = _wrapper_rest(parent, current)
    if isinstance(parent, ast.Try):
        if not _try_handlers_safe(parent, name):
            return False, []
        items.extend(filter(None, (parent.orelse, parent.finalbody)))
        return True, items
    if parent is scope:
        return True, items
    return isinstance(parent, _BLOCK_WRAPPERS), items


def _binding_continuations(
    statement: ast.stmt, name: str, scope: _Function, parents: dict[ast.AST, ast.AST],
) -> tuple[Sequence[ast.stmt], tuple[Sequence[ast.stmt], ...]] | None:
    current: ast.AST = statement
    chain: list[Sequence[ast.stmt]] = []
    while current is not scope:
        parent = parents.get(current)
        if parent is None:
            return None
        ok, items = _step_continuations(parent, current, name, scope)
        if not ok:
            return None
        chain.extend(items)
        current = parent
    return (chain[0], tuple(chain[1:])) if chain else None


def _call_binding(call: ast.Call, parents: dict[ast.AST, ast.AST]) -> str | None:
    match parents.get(call):
        case (
            ast.Assign(targets=[ast.Name(id=name)], value=value)
            | ast.AnnAssign(target=ast.Name(id=name), value=value)
        ) if value is call:
            return name
    return None


def _is_scalar_wrap(call: ast.Call, parent: ast.AST | None) -> bool:
    return (
        isinstance(parent, ast.Call)
        and isinstance(parent.func, ast.Name)
        and parent.func.id in _SCALAR_CONVERSIONS
        and len(parent.args) == 1
        and not parent.keywords
        and parent.args[0] is call
    )


def _flow_validated(
    flow: _ValidationFlow, statement: ast.stmt, call: ast.Call,
    chain: tuple[Sequence[ast.stmt], tuple[Sequence[ast.stmt], ...]],
) -> bool:
    if flow.name:
        return all(flow.check(*chain))
    return (
        isinstance(statement, ast.Match) and statement.subject is call
        and all(flow.check_cases(statement, *chain))
    )


class _UntypedCalls(AstWalker):
    def __init__(self, path: str, sources: frozenset[str], tree: ast.Module) -> None:
        self.path = path
        self.sources = sources
        self.owners = {source.rpartition(".")[0] for source in sources}
        self.names: dict[str, str] = {}
        self.returns: dict[str, str] = {}
        self.parents = _syntax_parents(ast.walk(tree))
        self.recorded: list[tuple[ast.expr, str]] = []

    def _qualified(self, node: ast.expr) -> str:
        match node:
            case ast.Name(id=name):
                return self.names.get(name, name)
            case ast.Attribute(value=owner, attr=name):
                return f"{self._receiver(owner)}.{name}"
            case _:
                return ""

    def _receiver(self, node: ast.expr) -> str:
        if not isinstance(node, ast.Call):
            return self._qualified(node)
        target = self._qualified(node.func)
        return self.returns.get(target, target if target in self.owners else "")

    def scan(
        self, body: list[ast.stmt], parameters: dict[str, str],
    ) -> None:
        previous = self.names, self.returns
        self.names = self.names | parameters | ScopedImports(body).names
        self.returns = self.returns.copy()
        for statement in body:
            self.walk(statement)
        self.names, self.returns = previous

    def _visit_header(self, node: _Function | ast.ClassDef) -> None:
        for child in ast.iter_child_nodes(node):
            if child not in node.body:
                self.walk(child)

    def _type_target(self, annotation: ast.expr | None) -> str:
        return "" if annotation is None else self._qualified(_annotation_expression(annotation))

    def _function_def(self, node: _Function) -> None:
        self.returns[node.name] = self._type_target(node.returns)
        self._visit_header(node)
        args = node.args
        parameters = {
            arg.arg: self._type_target(arg.annotation)
            for arg in (*args.posonlyargs, *args.args, *args.kwonlyargs, args.vararg, args.kwarg)
            if arg is not None
        }
        self.scan(node.body, parameters)

    def _class_def(self, node: ast.ClassDef) -> None:
        self._visit_header(node)
        self.scan(node.body, {})

    def _assign(self, node: ast.Assign | ast.AnnAssign) -> None:
        self._walk_children(node)
        if isinstance(node, ast.AnnAssign):
            targets: list[ast.expr] = [node.target]
            spelling = self._type_target(node.annotation)
        else:
            targets = node.targets
            spelling = self._receiver(node.value)
        for target in targets:
            if isinstance(target, ast.Name):
                self.names[target.id] = spelling

    def _call(self, node: ast.Call) -> None:
        target = self._qualified(node.func)
        if target in self.sources:
            self.recorded.append((node, target))
        self._walk_children(node)

    def _reference(self, node: ast.Attribute | ast.Name) -> None:
        parent = self.parents.get(node)
        called = isinstance(parent, ast.Call) and parent.func is node
        target = self._qualified(node)
        if target in self.sources and not called:
            self.recorded.append((node, target))
        self._walk_children(node)

    _handlers: ClassVar[NodeHandlers] = syntax_handlers(
        _function_def, _class_def, _assign, _call,
    ) | dict.fromkeys((ast.Attribute, ast.Name), _reference)

    def _node_validated(self, node: ast.Call, typeguards: frozenset[str]) -> bool:
        scope = _enclosing_function(node, self.parents)
        statement = _statement_for(node, self.parents)
        if scope is None or statement is None:
            return False
        if _is_scalar_wrap(node, self.parents.get(node)):
            return True
        flow = _ValidationFlow(_call_binding(node, self.parents) or "", typeguards)
        chain = _binding_continuations(statement, flow.name, scope, self.parents)
        return chain is not None and _flow_validated(flow, statement, node, chain)

    def findings(
        self, typeguards: frozenset[str],
    ) -> tuple[list[untyped_interior.Finding], set[int]]:
        rows: list[untyped_interior.Finding] = []
        validated: set[int] = set()
        for node, target in self.recorded:
            if isinstance(node, ast.Call) and self._node_validated(node, typeguards):
                validated.add(id(node))
            else:
                rows.append(untyped_interior.Finding(
                    path=self.path, line=node.lineno, code="untyped-source",
                    expression=ast.unparse(node), identity=target,
                ))
        return rows, validated


def _untyped_file(source: Path, path: str, sources: frozenset[str]) -> list[untyped_interior.Finding]:
    tree = read_python(path, source).tree
    typeguards = _typeguard_names(tree)
    calls = _UntypedCalls(path, sources, tree)
    calls.scan(tree.body, {})
    call_findings, validated = calls.findings(typeguards)
    annotations: list[untyped_interior.Finding] = []
    for name, annotation, value in (*_annotations(tree), *_type_aliases(tree)):
        if not _annotation_names(annotation, _UNTYPED_NAMES):
            continue
        if isinstance(value, ast.Call) and id(value) in validated:
            continue
        annotations.append(untyped_interior.Finding(
            path=path, line=annotation.lineno, code="object-annotation",
            expression=ast.unparse(_annotation_expression(annotation)), identity=name,
        ))
    return [*annotations, *call_findings]


def measure_untyped_interior(
    root: Path, files: list[str], sources: frozenset[str],
) -> list[untyped_interior.Finding]:
    """Find Python annotations and configured calls that use untyped data."""
    findings, errors = comments.read_files(
        root, files, lambda source, path: _untyped_file(source, path, sources),
        (OSError, SyntaxError, ValueError, RecursionError),
    )
    if errors:
        raise GateError("\n".join(error.text for error in errors))
    return findings


def _bound_name(node: ast.AST) -> str | None:
    match node:
        case ast.Name(id=name, ctx=ast.Store()) | ast.arg(arg=name):
            return name
        case (ast.FunctionDef(name=name) | ast.AsyncFunctionDef(name=name) | ast.ClassDef(name=name)
              | ast.ExceptHandler(name=name) | ast.MatchAs(name=name) | ast.MatchStar(name=name)
              | ast.TypeVar(name=name) | ast.TypeVarTuple(name=name) | ast.ParamSpec(name=name)):
            return name
        case ast.MatchMapping(rest=name):
            return name
        case ast.alias(name=imported, asname=alias) if imported != "*":
            return alias or imported.split(".")[0]
    return None


def _loop_targets(tree: ast.Module) -> set[ast.AST]:
    return {
        target for node in ast.walk(tree)
        if isinstance(node, (ast.For, ast.AsyncFor, ast.comprehension))
        for target in ast.walk(node.target)
    }


def _python_names(source: Path, path: str) -> list[names.Binding]:
    tree = read_python(path, source).tree
    loop_targets = _loop_targets(tree)
    found: list[names.Binding] = []
    for node in ast.walk(tree):
        if node in loop_targets or (name := _bound_name(node)) is None:
            continue
        assert isinstance(node, (ast.stmt, ast.expr, ast.arg, ast.excepthandler,
                                 ast.pattern, ast.type_param, ast.alias))
        found.append(names.Binding(path, node.lineno, name))
    return found


def measure_names(
    context: comments.CommentSource, files: list[str],
) -> tuple[list[names.Binding], list[comments.ReadError]]:
    """Extract Python binding locations from valid syntax and report read failures."""
    return comments.read_files(
        context.root, files, _python_names, (OSError, SyntaxError, ValueError, RecursionError),
    )


_BROAD_EXCEPTIONS = {"Exception", "BaseException"}


def _broad_exception(node: ast.expr | None) -> bool:
    match node:
        case None:
            return True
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


def _handler_nodes(handler: ast.ExceptHandler, *, active_only: bool = False) -> Iterator[ast.AST]:
    stack: list[ast.AST] = list(reversed(handler.body))
    while stack:
        node = stack.pop()
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)):
            continue
        if isinstance(node, ast.ExceptHandler) and (active_only or node.name == handler.name):
            continue
        yield node
        stack.extend(reversed(list(ast.iter_child_nodes(node))))


def _name_loads(name: str, nodes: list[ast.AST]) -> Iterator[ast.Name]:
    return (
        node for node in nodes
        if isinstance(node, ast.Name) and node.id == name and isinstance(node.ctx, ast.Load)
    )


def _assigned_exception_used(
    target: ast.AST, parents: dict[ast.AST, ast.AST], nodes: list[ast.AST],
) -> bool:
    if not isinstance(target, ast.Name):
        return True
    return any(not isinstance(parents.get(load), ast.Expr) for load in _name_loads(target.id, nodes))


def _value_used(node: ast.AST, parents: dict[ast.AST, ast.AST], nodes: list[ast.AST]) -> bool:
    match parents.get(node):
        case ast.Expr():
            return False
        case ast.Assign(targets=targets):
            return any(_assigned_exception_used(target, parents, nodes) for target in targets)
        case ast.AnnAssign(target=target):
            return _assigned_exception_used(target, parents, nodes)
    return True


_LOGGING_EXCEPTION = "exception"
_LOGGING_LEVELS = {"debug", "info", "warning", "warn", "error", "critical", "log", _LOGGING_EXCEPTION}


def _logging_reports(node: ast.Call) -> bool:
    if not isinstance(node.func, ast.Attribute):
        return False
    if node.func.attr not in _LOGGING_LEVELS:
        return False
    keywords = {argument.arg: argument.value for argument in node.keywords}
    reporting = keywords.get("exc_info")
    if reporting is None:
        return node.func.attr == _LOGGING_EXCEPTION
    return isinstance(reporting, ast.Constant) and bool(reporting.value)


def _active_error_used(node: ast.AST, parents: dict[ast.AST, ast.AST], nodes: list[ast.AST]) -> bool:
    match node:
        case ast.Raise(cause=cause):
            return cause is None
        case ast.Call(func=ast.Attribute(value=ast.Name(id="sys"), attr="exception")):
            return _value_used(node, parents, nodes)
        case ast.Call(func=ast.Attribute(value=ast.Name(id="traceback"), attr="print_exc")):
            return True
        case ast.Call():
            return _logging_reports(node)
    return False


def _named_recovery(nodes: list[ast.AST], subsequent_reads: set[str]) -> bool:
    for node in nodes:
        match node:
            case ast.Return() | ast.Raise():
                return True
            case ast.Name(id=name, ctx=ast.Store()) if name in subsequent_reads:
                return True
    return False


def _caught_name_used(
    name: str | None, nodes: list[ast.AST], parents: dict[ast.AST, ast.AST],
) -> bool:
    if name is None:
        return False
    return any(not isinstance(parents.get(load), ast.Expr) for load in _name_loads(name, nodes))


def _nonnoop_swallowed(handler: ast.ExceptHandler, subsequent_reads: set[str]) -> bool:
    nodes = list(_handler_nodes(handler))
    parents = _syntax_parents(nodes)
    if _caught_name_used(handler.name, nodes, parents):
        return False
    active = _handler_nodes(handler, active_only=True)
    if any(_active_error_used(node, parents, nodes) for node in active):
        return False
    return not _named_recovery(nodes, subsequent_reads) if not _broad_exception(handler.type) else True


def _swallowed_handler(
    path: str, handler: ast.ExceptHandler, subsequent_reads: set[str],
) -> swallowed_errors.Finding | None:
    body = [_discard_statement(statement) for statement in handler.body]
    if None in body and not _nonnoop_swallowed(handler, subsequent_reads):
        return None
    rendered = [ast.unparse(statement) for statement in handler.body]
    exception = handler.type
    clause = "bare except" if exception is None else f"except {ast.unparse(exception)}"
    construct = f"{clause}: {'; '.join(rendered)}"
    return swallowed_errors.Finding(path, handler.lineno, "python", construct, ast.dump(handler))


def _scope_bindings(node: ast.AST) -> Iterator[str]:
    if (name := _bound_name(node)) is not None:
        yield name
    if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)):
        return
    if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Del):
        yield node.id
    for child in ast.iter_child_nodes(node):
        yield from _scope_bindings(child)


def _suppression_row(node: ast.AST, names: dict[str, str], path: str) -> swallowed_errors.Finding | None:
    if not isinstance(node, ast.Call) or not node.args:
        return None
    if _surface_name(node.func, names) != "contextlib.suppress":
        return None
    arguments = ", ".join(ast.unparse(argument) for argument in node.args)
    return swallowed_errors.Finding(
        path, node.lineno, "python", f"suppress({arguments})", ast.dump(node),
    )


@dataclass(frozen=True)
class _SuppressionScope:
    names: dict[str, str]
    closure: dict[str, str]


def _scan_suppression_scope(
    statements: list[ast.stmt], scope: _SuppressionScope, path: str,
) -> Iterator[swallowed_errors.Finding]:
    for statement in statements:
        yield from _scan_suppression(statement, scope, path)


def _suppression_bindings(scope: _Function | ast.ClassDef, parent: _SuppressionScope) -> _SuppressionScope:
    if isinstance(scope, ast.ClassDef):
        return _SuppressionScope(parent.names.copy(), parent.closure)
    locals_ = dict.fromkeys((name for statement in scope.body for name in _scope_bindings(statement)), "")
    parameters = {
        arg.arg: "" for arg in (
            *scope.args.posonlyargs, *scope.args.args, *scope.args.kwonlyargs,
            scope.args.vararg, scope.args.kwarg,
        )
        if arg is not None
    }
    names = parent.closure | locals_ | parameters
    return _SuppressionScope(names, names)


def _context_suppressions(
    items: list[ast.withitem], names: dict[str, str], path: str,
) -> Iterator[swallowed_errors.Finding]:
    for item in items:
        if (row := _suppression_row(item.context_expr, names, path)) is not None:
            yield row
        if item.optional_vars is not None:
            names.update(dict.fromkeys(assignment_names(item.optional_vars), ""))


def _scan_suppression(
    node: ast.AST, scope: _SuppressionScope, path: str,
) -> Iterator[swallowed_errors.Finding]:
    match node:
        case ast.FunctionDef() | ast.AsyncFunctionDef() | ast.ClassDef():
            yield from _scan_suppression_scope(node.body, _suppression_bindings(node, scope), path)
            scope.names[node.name] = ""
            return
        case ast.With(items=items) | ast.AsyncWith(items=items):
            yield from _context_suppressions(items, scope.names, path)
        case ast.Assign() | ast.AnnAssign() | ast.AugAssign() | ast.Delete():
            scope.names.update(dict.fromkeys(_scope_bindings(node), ""))
        case ast.Import() | ast.ImportFrom():
            scope.names.update(ScopedImports([node]).names)
    for child in ast.iter_child_nodes(node):
        yield from _scan_suppression(child, scope, path)


def _subsequent_reads(handler: ast.ExceptHandler, parents: dict[ast.AST, ast.AST]) -> set[str]:
    scope = _import_scope(handler, parents)
    end = handler.end_lineno or handler.lineno
    return {
        item.id for item in ast.walk(scope)
        if isinstance(item, ast.Name) and isinstance(item.ctx, ast.Load) and item.lineno > end
    }


def _empty_default_match(path: str, node: ast.Match) -> swallowed_errors.Finding | None:
    match node.cases[-1]:
        case ast.match_case(
            guard=None,
            pattern=ast.MatchAs(pattern=None, name=None) as pattern,
            body=body,
        ) as case if all(
            isinstance(statement, ast.Pass)
            or (isinstance(statement, ast.Expr) and isinstance(statement.value, ast.Constant))
            for statement in body
        ):
            rendered = "; ".join(ast.unparse(statement) for statement in body)
            return swallowed_errors.Finding(
                path, pattern.lineno, "python", f"case _: {rendered}", ast.dump(case),
            )
    return None


def _python_swallowed(source: Path, path: str) -> list[swallowed_errors.Finding]:
    tree = read_python(path, source).tree
    parents = _syntax_parents(ast.walk(tree))
    rows: list[swallowed_errors.Finding] = []
    for node in parents:
        if isinstance(node, ast.ExceptHandler):
            row = _swallowed_handler(path, node, _subsequent_reads(node, parents))
        elif isinstance(node, ast.Match):
            row = _empty_default_match(path, node)
        else:
            continue
        if row is not None:
            rows.append(row)
    bindings: dict[str, str] = {}
    rows.extend(_scan_suppression_scope(tree.body, _SuppressionScope(bindings, bindings), path))
    return sorted(rows, key=lambda row: (row.line, row.construct))


def measure_swallowed_errors(
    context: comments.CommentSource, files: list[str],
) -> tuple[list[swallowed_errors.Finding], list[comments.ReadError]]:
    """Report exception handlers that discard failures the gate expects code to retain."""
    return comments.read_files(
        context.root, files, _python_swallowed, (OSError, SyntaxError, ValueError, RecursionError),
    )


@runtime_checkable
class _SpecFinder(Protocol):
    _get_spec: Callable[[str, Sequence[str]], ModuleSpec]


def _repository_finder() -> Callable[[str, Sequence[str]], ModuleSpec]:
    """Use CPython's ordered lookup with a directory cache for this extraction.

    The returned finder collects fixed namespace portions from the supplied paths.
    """
    bootstrap = import_module("importlib._bootstrap_external")
    get_loaders: Callable[[], list[tuple[type, list[str]]]] = bootstrap._get_supported_file_loaders
    loaders = get_loaders()

    class RepositoryFinder(PathFinder):
        _path_importer_cache = staticmethod(cache(
            lambda path: FileFinder(path, *loaders)
        ))

    finder: _SpecFinder | type[PathFinder] = RepositoryFinder
    if not isinstance(finder, _SpecFinder):
        raise AttributeError("PathFinder._get_spec is unavailable")
    return finder._get_spec


@dataclass(frozen=True)
class _PythonDiscovery:
    imports: PythonImports
    find: Callable[[str, Sequence[str]], ModuleSpec]
    _steps: dict[tuple[str, tuple[str, ...]], ModuleSpec] = field(
        default_factory=dict, init=False, repr=False, compare=False,
    )

    def _step(self, part: str, search: Sequence[str]) -> ModuleSpec:
        step = (part, tuple(search))
        if step not in self._steps:
            self._steps[step] = self.find(part, search)
        return self._steps[step]

    def spec(self, name: str, directories: Sequence[str] | None) -> ModuleSpec | None:
        found: ModuleSpec | None = None
        for part in name.split("."):
            if not directories:
                return None
            found = self._step(part, directories)
            directories = found.submodule_search_locations
        assert found is not None
        return found if found.loader is not None or directories else None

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


_RUN_MODULE = "runpy.run_module"
_PATH_LOADERS = {
    "runpy.run_path": (
        Signature((
            Parameter("path_name", Parameter.POSITIONAL_OR_KEYWORD),
            Parameter("init_globals", Parameter.POSITIONAL_OR_KEYWORD, default=None),
            Parameter("run_name", Parameter.POSITIONAL_OR_KEYWORD, default=None),
        )),
        "path_name",
    ),
    _RUN_MODULE: (
        Signature((
            Parameter("mod_name", Parameter.POSITIONAL_OR_KEYWORD),
            Parameter("init_globals", Parameter.POSITIONAL_OR_KEYWORD, default=None),
            Parameter("run_name", Parameter.POSITIONAL_OR_KEYWORD, default=None),
            Parameter("alter_sys", Parameter.POSITIONAL_OR_KEYWORD, default=False),
        )),
        "mod_name",
    ),
    "importlib.util.spec_from_file_location": (
        Signature((
            Parameter("name", Parameter.POSITIONAL_OR_KEYWORD),
            Parameter("location", Parameter.POSITIONAL_OR_KEYWORD, default=None),
            Parameter("loader", Parameter.KEYWORD_ONLY, default=None),
            Parameter("submodule_search_locations", Parameter.KEYWORD_ONLY, default=None),
        )),
        "location",
    ),
}
_LOADER_NAMES = {target.rsplit(".", 1)[1] for target in _PATH_LOADERS}
_LOADER_MODULES = {target.rsplit(".", 1)[0] for target in _PATH_LOADERS}
_LOADER_HEADS = {module.split(".", 1)[0] for module in _LOADER_MODULES}
_IMPORTS = (ast.Import, ast.ImportFrom)
_ANNOTATION_FIELDS = ("annotation", "returns", "bound", "default_value")


def _loader_assignments(
    table: symtable.SymbolTable, heads: set[str],
) -> Iterator[tuple[symtable.SymbolTable, symtable.Symbol]]:
    tables = [table]
    for scope in tables:
        tables.extend(scope.get_children())
        for head in heads.intersection(scope.get_identifiers()):
            symbol = scope.lookup(head)
            if symbol.is_assigned() or symbol.is_parameter():
                yield scope, symbol


def _assigned_loader_symbols(table: symtable.SymbolTable) -> Iterator[tuple[str, str]]:
    for scope, symbol in _loader_assignments(table, _LOADER_HEADS):
        head = symbol.get_name()
        yield head, f"{head!r} has another binding in {scope.get_type()} scope"


def _loader_writes(nodes: Sequence[ast.AST]) -> set[str]:
    written = {
        node.id for node in nodes
        if isinstance(node, ast.Name) and isinstance(node.ctx, (ast.Store, ast.Del))
    }
    return _LOADER_HEADS & written


def _imported_heads(imports: list[ast.Import | ast.ImportFrom]) -> Counter[str]:
    return Counter(alias.asname or alias.name.split(".", 1)[0] for node in imports for alias in node.names)


def _loader_binding_refusals(
    table: symtable.SymbolTable, nodes: Sequence[ast.AST], imports: list[ast.Import | ast.ImportFrom],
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


def _call_arguments(call: ast.Call, parameters: Signature) -> dict[str, ast.expr | tuple[ast.expr, ...]]:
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


def _loader_arguments(call: ast.Call, target: str) -> dict[str, ast.expr]:
    loader_signature, _parameter = _PATH_LOADERS[target]
    bound = _call_arguments(call, loader_signature)
    result: dict[str, ast.expr] = {}
    for key, value in bound.items():
        assert isinstance(value, ast.expr)
        result[key] = value
    return result


def _sole_imports(
    table: symtable.SymbolTable, imports: list[ast.Import | ast.ImportFrom],
) -> dict[str, str]:
    """Map each name the whole file binds only by one import; a star import can bind every name."""
    heads = _imported_heads(imports)
    rebound = {symbol.get_name() for _, symbol in _loader_assignments(table, {*heads, "__file__"})}
    return {
        name: target for name, target in ScopedImports([*imports]).names.items()
        if heads[name] + heads["*"] == 1 and rebound.isdisjoint((name, "__file__"))
    }


def _sibling_name(node: ast.expr | None, sole_imports: Mapping[str, str]) -> str | None:
    """Return the literal file name a path expression selects beside the loading file."""
    match node:
        case ast.Call(
            func=ast.Attribute(value=own, attr="with_name"),
            args=[ast.Constant(value=str() as name)], keywords=[],
        ) | ast.BinOp(
            left=ast.Attribute(value=own, attr="parent"), op=ast.Div(),
            right=ast.Constant(value=str() as name),
        ):
            pass
        case _:
            return None
    match own:
        case ast.Call(func=func, args=[ast.Name(id="__file__")], keywords=[]):
            head, *rest = callee_parts(func) or ("",)
            constructor = ".".join((sole_imports.get(head, ""), *rest))
            if constructor in _PATH_TYPES and name == PurePosixPath(name).name:
                return name
    return None


def _path_operand(
    node: ast.expr | None, sole_imports: Mapping[str, str],
) -> tuple[str | None, str | None]:
    """Return the path a path expression names from the loading file, or why it names none."""
    value = _string_literal(node)
    if value is None:
        value = _sibling_name(node, sole_imports)
    return value, None if value is not None else "the path argument must be an unambiguous string literal"


def _string_literal(node: ast.expr | None) -> str | None:
    """Return the literal string represented by a syntax node, when statically available."""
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
    """Track a potential dynamic loader with its call, statement and annotation context."""
    node: ast.Name | ast.Attribute
    call: ast.Call | None
    statement: int
    target: str
    in_annotation: bool


def _reference_at(
    node: ast.Name | ast.Attribute, parents: dict[ast.AST, ast.AST], index: int,
) -> _LoaderReference:
    name = node.id if isinstance(node, ast.Name) else node.attr
    parent = parents.get(node)
    call = parent if isinstance(parent, ast.Call) and parent.func is node else None
    target = ".".join(callee_parts(node)) or name
    return _LoaderReference(node, call, index, target, _in_annotation(node, parents))


def _is_loader_node(node: ast.AST) -> TypeGuard[ast.Name | ast.Attribute]:
    return (isinstance(node, ast.Name) and node.id in _LOADER_NAMES) or (
        isinstance(node, ast.Attribute) and node.attr in _LOADER_NAMES
    )


def _loader_references(tree: ast.Module) -> Iterator[_LoaderReference]:
    for index, statement in enumerate(tree.body):
        nodes = list(ast.walk(statement))
        candidates = [node for node in nodes if _is_loader_node(node)]
        if not candidates:
            continue
        parents = _syntax_parents(nodes)
        for node in candidates:
            yield _reference_at(node, parents, index)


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


@dataclass(frozen=True, kw_only=True)
class _PythonGraphInputs:
    contracts: ContractLookup
    python_modules: list[str]
    literal_paths: dict[str, str]
    shadow_modules: dict[str, str]
    evidence: DependencyEvidence


def _call_site(source: str, call: ast.Call) -> tuple[str, int, int]:
    return source, call.lineno, call.col_offset


def _path_load_operand(
    reference: _LoaderReference, sole_imports: Mapping[str, str],
) -> tuple[str | None, str | None, str | None]:
    if reference.call is None or reference.target not in _PATH_LOADERS:
        return None, "the loader is not called directly", None
    try:
        arguments = _loader_arguments(reference.call, reference.target)
    except TypeError as error:
        return None, f"invalid loader arguments ({error})", None
    operand = arguments.get(_PATH_LOADERS[reference.target][1])
    value, refusal = _path_operand(operand, sole_imports)
    return value, refusal, _string_literal(arguments.get("run_name"))


def _path_load_targets(
    discovery: _PythonDiscovery, reference: _LoaderReference, source: str, paths: dict[str, str],
    literal: str | None,
) -> tuple[str, ...]:
    if literal is None:
        return tuple(sorted(paths.values()))
    if reference.target == _RUN_MODULE:
        directories = discovery.imports.directories(Path(source))
        executed = discovery.origin(f"{literal}.__main__", directories)
        target = paths.get(executed or discovery.origin(literal, directories) or "")
    else:
        target = measured_path(discovery.imports.root, source, paths, literal)
    return (target,) if target is not None else ()


def _unmeasured_path(path: str | None) -> str:
    return f"path {path!r} does not resolve to a measured module"


def _path_loads(
    discovery: _PythonDiscovery,
    source: str,
    facts: _PythonSource,
    inputs: _PythonGraphInputs,
) -> Iterator[Edge]:
    positions = facts.positions
    import_refusals = _loader_import_refusals(
        discovery, source, facts.refusals, inputs.shadow_modules, positions
    )
    for reference in facts.references:
        target = reference.target
        reason = _loader_reference_refusal(reference, positions, import_refusals)
        established, operand_error, run_name = _path_load_operand(reference, facts.sole_imports)
        reason = reason or operand_error
        possible = _path_load_targets(discovery, reference, source, inputs.literal_paths, established)
        if reason is None:
            if possible:
                assert reference.call is not None
                edge = Edge(
                    source, possible[0], reference.node.lineno, module_graph.PATH_LOAD,
                    uses_names=run_name != "__main__",
                )
                if edge.uses_names:
                    inputs.evidence.loads[_call_site(source, reference.call)] = edge
                yield edge
                continue
            reason = _unmeasured_path(established)
        assert reference.node.end_lineno is not None
        inputs.evidence.unresolved.append(unresolved(
            source,
            reference.node.end_lineno,
            reason,
            f"unresolved path load {target}: {reason}",
            reference=UnresolvedReference(
                kind=module_graph.PATH_LOAD, operand=target, possible_targets=possible,
            ),
        ))


def _from_loader_diagnostics(
    source: str, imports: list[ast.Import | ast.ImportFrom], paths: Mapping[str, str],
) -> Iterator[UnresolvedDiagnostic]:
    reason = "a from import does not bind the loader module"
    possible = tuple(sorted(set(paths.values())))
    return (
        unresolved(
            source,
            node.lineno,
            reason,
            f"unresolved path load {alias.name}: {reason}",
            reference=UnresolvedReference(
                kind=module_graph.PATH_LOAD, operand=alias.name, possible_targets=possible,
            ))
        for node in imports if isinstance(node, ast.ImportFrom)
        for alias in node.names if alias.name in _LOADER_NAMES
    )


@dataclass(frozen=True)
class _LaunchedEntry:
    """Locate one entry a process launch runs, or a launch whose command is computed."""
    launcher: str
    line: int
    entry: Entry
    operand: ast.expr | None
    language: str | None


def _launch_edges(
    source: str, root: Path, facts: _PythonSource, inputs: _PythonGraphInputs,
    entries: Iterable[_LaunchedEntry],
) -> Iterator[Edge]:
    """Resolve each launched script as a path load resolves its operand."""
    for script in entries:
        if script.entry != Entry.SCRIPT:
            continue
        reason: str | None = "the launch command is not a literal argument list"
        if script.operand is not None:
            literal, reason = _path_operand(script.operand, facts.sole_imports)
            if literal is not None:
                target = measured_path(root, source, inputs.literal_paths, literal)
                if target is not None:
                    yield Edge(source, target, script.line, Edge.LAUNCH, uses_names=False)
                    continue
                reason = _unmeasured_path(literal)
        assert reason is not None
        inputs.evidence.unresolved.append(unresolved(
            source, script.line, reason, f"unresolved launch {script.launcher}: {reason}",
            reference=UnresolvedReference(
                kind=Edge.LAUNCH, operand=script.launcher, possible_targets=(),
            ),
        ))


_IMPORTLIB = import_module.__module__
_IMPORT_MODULE = import_module.__name__
_MODULE_IMPORTS = {(_IMPORT_MODULE,), (_IMPORTLIB, _IMPORT_MODULE)}
_UNRESOLVED_BINDING = "callable binding is unresolved"
_MODULE_IMPORT_SIGNATURE = signature(import_module)
_NAMESPACE_CALLS = frozenset({("globals",), ("locals",)})


@dataclass(frozen=True)
class _DynamicImport:
    """A dynamic module import call and any refusal to prove its callable binding."""
    call: ast.Call
    refusal: str | None = None


def _namespace_calls(nodes: list[ast.AST]) -> list[tuple[ast.Call, tuple[str, ...]]]:
    return [(node, callee_parts(node.func)[-1:]) for node in nodes if isinstance(node, ast.Call)]


def _import_heads_from_nodes(nodes: list[ast.AST]) -> Counter[str]:
    return _imported_heads([node for node in nodes if isinstance(node, _IMPORTS)])


def _ordinary_dict_builtin(nodes: list[ast.AST], table: symtable.SymbolTable) -> bool:
    imports = _import_heads_from_nodes(nodes)
    return not (imports["dict"] or imports["*"] or any(_loader_assignments(table, {"dict"})))


def _syntax_parents(nodes: Iterable[ast.AST]) -> dict[ast.AST, ast.AST]:
    return {child: node for node in nodes for child in ast.iter_child_nodes(node)}


def _exec_changes_namespace(
    calls: list[tuple[ast.Call, tuple[str, ...]]], nodes: list[ast.AST], table: symtable.SymbolTable,
) -> bool:
    executions = [node for node, parts in calls if parts == ("exec",)]
    if not executions:
        return False
    builtin_dict = _ordinary_dict_builtin(nodes, table)
    parents = _syntax_parents(nodes)
    return any(
        not _exec_in_private_namespace(node, parents, builtin_dict=builtin_dict) for node in executions
    )


def _computed_namespace(nodes: list[ast.AST], table: symtable.SymbolTable) -> bool:
    for node in nodes:
        match node:
            case ast.Attribute(attr=name, ctx=ast.Store() | ast.Del()) if name == _IMPORT_MODULE:
                return True
    calls = _namespace_calls(nodes)
    return any(parts in _NAMESPACE_CALLS for _, parts in calls) or _exec_changes_namespace(
        calls, nodes, table,
    )


def _private_namespace_assignment(
    name: str, statement: ast.Expr, parents: dict[ast.AST, ast.AST], *, builtin_dict: bool,
) -> bool:
    previous = _previous_statement(statement, parents)
    match previous:
        case ast.Assign(targets=[ast.Name(id=target)], value=value) if target == name:
            return isinstance(value, ast.Dict) or (
                builtin_dict and isinstance(value, ast.Call) and callee_parts(value.func) == ("dict",)
            )
        case _:
            return False


def _writes_expression_binding(node: ast.AST) -> bool:
    return any(isinstance(part, ast.NamedExpr) for part in ast.walk(node))


def _exec_in_private_namespace(
    call: ast.Call, parents: dict[ast.AST, ast.AST], *, builtin_dict: bool,
) -> bool:
    match call.args:
        case [code, ast.Dict() | ast.Name() as namespace] if (
            not call.keywords and not isinstance(code, ast.Starred)
        ):
            if isinstance(namespace, ast.Dict):
                return True
            parent = parents.get(call)
            return (
                isinstance(parent, ast.Expr)
                and not _writes_expression_binding(code)
                and _private_namespace_assignment(
                    namespace.id, parent, parents, builtin_dict=builtin_dict,
                )
            )
        case _:
            return False


def _previous_statement(statement: ast.stmt, parents: dict[ast.AST, ast.AST]) -> ast.AST | None:
    for _, suite in ast.iter_fields(parents[statement]):
        if isinstance(suite, list) and statement in suite:
            index = suite.index(statement)
            if index:
                preceding: ast.AST = suite[index - 1]
                return preceding
    return None


def _loader_definition(tree: ast.Module) -> _Function | None:
    definitions = [node for node in tree.body if isinstance(node, _Function) and node.name == _IMPORT_MODULE]
    if len(definitions) != 1:
        return None
    return definitions[0]


def _helper_has_one_binding(table: symtable.SymbolTable, nodes: list[ast.AST]) -> bool:
    namespaces = table.lookup(_IMPORT_MODULE).get_namespaces()
    writes = list(_loader_assignments(table, {_IMPORT_MODULE}))
    return len(namespaces) == len(writes) == 1 and not any(
        binding_name(node) == _IMPORT_MODULE for node in nodes
    )


def _plain_import_helper(tree: ast.Module, table: symtable.SymbolTable) -> bool:
    definition = _loader_definition(tree)
    if definition is None or definition.decorator_list:
        return False
    nodes = list(ast.walk(tree))
    imports = _import_heads_from_nodes(nodes)
    return not (imports[_IMPORT_MODULE] or imports["*"]) and _helper_has_one_binding(table, nodes) and (
        not _computed_namespace(nodes, table)
    )


def _repository_python_path(root: Path, path: Path) -> bool:
    if path.suffix != SourceLanguage.PYTHON.suffix:
        return False
    return path.is_relative_to(root) and path.resolve() == path


def _read_repository_source(
    root: Path, origin: str, providers: dict[str, str] | None,
) -> tuple[ast.Module, symtable.SymbolTable] | None:
    path = Path(origin)
    if providers is not None and origin not in providers:
        return None
    if not _repository_python_path(root, path):
        return None
    try:
        return parse_source(root, path.relative_to(root).as_posix())
    except ValueError:
        return None


def _repository_import_helper(
    discovery: _PythonDiscovery, source: Path, node: ast.ImportFrom,
    providers: dict[str, str] | None,
) -> bool:
    base = _from_base(discovery.imports, source, node)
    if base is None or (origin := discovery.origin(*base)) is None:
        return False
    parsed = _read_repository_source(discovery.imports.root, origin, providers)
    return parsed is not None and _plain_import_helper(*parsed)


def _module_qualified_head(alias: ast.alias) -> str | None:
    if alias.name.partition(".")[0] != _IMPORTLIB:
        return None
    if not alias.asname:
        return _IMPORTLIB
    return alias.asname if alias.name == _IMPORTLIB else None


def _module_loader_spelling(node: ast.Import | ast.ImportFrom, alias: ast.alias) -> tuple[str, ...] | None:
    if isinstance(node, ast.ImportFrom):
        return (alias.asname or alias.name,) if alias.name == _IMPORT_MODULE else None
    head = _module_qualified_head(alias)
    return (head, _IMPORT_MODULE) if head is not None else None


def _declared_module_loaders(
    imports: list[ast.Import | ast.ImportFrom],
) -> Iterator[tuple[tuple[str, ...], ast.Import | ast.ImportFrom]]:
    return (
        (spelling, node) for node in imports for alias in node.names
        if (spelling := _module_loader_spelling(node, alias)) is not None
    )

_ImportScope = (
    ast.Module | _Function | ast.ClassDef | ast.Lambda
    | ast.ListComp | ast.SetComp | ast.DictComp | ast.GeneratorExp
)


def _import_scope(node: ast.AST, parents: dict[ast.AST, ast.AST]) -> _ImportScope:
    while (parent := parents.get(node)) is not None:
        if isinstance(parent, _ImportScope):
            match parent:
                case ast.FunctionDef(body=body) | ast.AsyncFunctionDef(body=body) | ast.ClassDef(body=body):
                    owned = node in body
                case ast.Lambda(body=body):
                    owned = node is body
                case _:
                    owned = True
            if owned:
                return parent
        node = parent
    assert isinstance(node, ast.Module)
    return node


def _assigned_loader_lines(
    table: symtable.SymbolTable, heads: set[str],
) -> dict[str, set[int]]:
    assignments: dict[str, set[int]] = defaultdict(set)
    for scope, symbol in _loader_assignments(table, heads):
        line = 0 if symbol.is_global() or symbol.is_nonlocal() else scope.get_lineno()
        assignments[symbol.get_name()].add(line)
    return assignments


def _scope_line(node: ast.AST, parents: dict[ast.AST, ast.AST]) -> int:
    scope = _import_scope(node, parents)
    return 0 if isinstance(scope, ast.Module) else scope.lineno


def _visible_scopes(node: ast.AST, parents: dict[ast.AST, ast.AST]) -> Iterator[int]:
    scope = _import_scope(node, parents)
    while not isinstance(scope, ast.Module):
        yield scope.lineno
        scope = _import_scope(scope, parents)
        while isinstance(scope, ast.ClassDef):
            scope = _import_scope(scope, parents)
    yield 0


@dataclass(frozen=True)
class _ModuleLoaderEvidence:
    declarations: dict[tuple[str, ...], ast.Import | ast.ImportFrom]
    assignment_lines: dict[str, set[int]]
    parents: dict[ast.AST, ast.AST]

    def prove(self, call: ast.Call, parts: tuple[str, ...]) -> ast.Import | ast.ImportFrom | None:
        declaration = self.declarations.get(parts)
        head = parts[0]
        if declaration is None:
            return None
        lines = set(_visible_scopes(call, self.parents))
        if (self.assignment_lines.get(head, set()) & lines
                or _scope_line(declaration, self.parents) not in lines):
            return None
        return declaration


@dataclass(frozen=True)
class _ModuleImportResolver:
    discovery: _PythonDiscovery
    source: Path
    providers: dict[str, str] | None
    evidence: _ModuleLoaderEvidence
    top_level: list[ast.stmt]
    local_helper: bool

    def resolve(self, call: ast.Call, parts: tuple[str, ...]) -> _DynamicImport | None:
        if parts == (_IMPORT_MODULE,) and self.local_helper:
            return None
        declaration = self.evidence.prove(call, parts)
        if declaration is None:
            return _DynamicImport(call, _UNRESOLVED_BINDING)
        if isinstance(declaration, ast.ImportFrom):
            return self.from_import(call, declaration)
        return self.standard(call)

    def from_import(self, call: ast.Call, declaration: ast.ImportFrom) -> _DynamicImport | None:
        if not declaration.level and declaration.module == _IMPORTLIB:
            return self.standard(call)
        if declaration in self.top_level and _repository_import_helper(
            self.discovery, self.source, declaration, self.providers,
        ):
            return None
        return _DynamicImport(call, _UNRESOLVED_BINDING)

    def standard(self, call: ast.Call) -> _DynamicImport:
        shadow = _loader_shadow(self.discovery, self.source.as_posix(), _IMPORTLIB, {})
        refusal = (
            None if shadow is None else
            f"repository module or package {shadow!r} provides {_IMPORTLIB!r}"
        )
        return _DynamicImport(call, refusal)


def _module_call_sites(
    nodes: list[ast.AST], spellings: set[tuple[str, ...]],
) -> list[tuple[ast.Call, tuple[str, ...]]]:
    return [
        (node, parts) for node in nodes
        if isinstance(node, ast.Call) and (parts := callee_parts(node.func)) in spellings
    ]


def _unambiguous_imports(
    declarations: dict[tuple[str, ...], ast.Import | ast.ImportFrom],
    heads: Counter[str],
    *, computed_namespace: bool,
) -> dict[tuple[str, ...], ast.Import | ast.ImportFrom]:
    if computed_namespace or heads["*"]:
        return {}
    return {parts: node for parts, node in declarations.items() if heads[parts[0]] == 1}


@dataclass(frozen=True)
class _DynamicBindings:
    tree: ast.Module
    table: symtable.SymbolTable
    nodes: list[ast.AST]
    imports: list[ast.Import | ast.ImportFrom]

    def calls(
        self, discovery: _PythonDiscovery, source: Path, providers: dict[str, str] | None,
    ) -> Iterator[_DynamicImport]:
        declarations = dict(_declared_module_loaders(self.imports))
        spellings = _MODULE_IMPORTS | declarations.keys()
        calls = _module_call_sites(self.nodes, spellings)
        if not calls:
            return
        reliable = _unambiguous_imports(
            declarations, _imported_heads(self.imports),
            computed_namespace=_computed_namespace(self.nodes, self.table),
        )
        evidence = _ModuleLoaderEvidence(
            reliable, _assigned_loader_lines(self.table, {parts[0] for parts in spellings}),
            _syntax_parents(self.nodes),
        )
        resolver = _ModuleImportResolver(
            discovery, source, providers, evidence, self.tree.body,
            _plain_import_helper(self.tree, self.table),
        )
        for call, parts in calls:
            reference = resolver.resolve(call, parts)
            if reference is not None:
                yield reference


@dataclass(frozen=True)
class _DynamicOperand:
    name: str
    package: ast.expr | None

    @classmethod
    def read(cls, call: ast.Call) -> _DynamicOperand:
        arguments = _call_arguments(call, _MODULE_IMPORT_SIGNATURE)
        name_node = arguments["name"]
        assert isinstance(name_node, ast.expr)
        name = _string_literal(name_node)
        if name is None:
            raise ValueError("module name must be a string literal")
        package = arguments.get("package")
        assert package is None or isinstance(package, ast.expr)
        return cls(name, package)

    @property
    def suffix(self) -> str | None:
        if not self.name.startswith("."):
            return None
        match self.package:
            case None | ast.Constant() | ast.Name(id="__package__"):
                return None
            case _:
                return self.name.lstrip(".")

    def base(self, imports: PythonImports, source: Path) -> tuple[str, list[str]] | None:
        if not self.name.startswith("."):
            return self.name, imports.directories(source)
        match self.package:
            case ast.Name(id="__package__"):
                module = self.name.lstrip(".")
                return _relative_base(imports, source, module, len(self.name) - len(module))
            case ast.Constant(value=str() as package):
                return importlib.util.resolve_name(self.name, package), imports.directories(source)
            case _:
                raise ValueError("relative import requires __package__ or a literal package name")


def _dynamic_import_base(
    imports: PythonImports, source: Path, reference: _DynamicImport,
) -> tuple[str, list[str]] | None:
    """Resolve the static import spelling and lookup directories for a dynamic import call."""
    if reference.refusal is not None:
        raise ValueError(reference.refusal)
    return _DynamicOperand.read(reference.call).base(imports, source)


@dataclass(frozen=True)
class _DynamicResolver:
    discovery: _PythonDiscovery
    paths: Mapping[str, str]
    identities: Mapping[str, frozenset[str]]
    evidence: DependencyEvidence

    def target(self, name: str, directories: Sequence[str]) -> str | None:
        """Return a measured file only if discovery selects its origin."""
        origin = self.discovery.origin(name, directories)
        return self.paths.get(origin) if origin is not None else None

    def possible(
        self, source: Path, operand: _DynamicOperand | None, target: str | None,
    ) -> tuple[str, ...]:
        """Use a fixed target, a discovered suffix, or every name the reader accepts."""
        suffix = operand.suffix if operand is not None else None
        if operand is not None and suffix is None:
            return (target,) if target is not None else ()
        return _computed_import_targets(self, source, suffix)

    def resolve(
        self, source: Path, reference: _DynamicImport,
    ) -> tuple[_DynamicOperand | None, str | None, str | None]:
        """Read the call once and retain both its resolved target and any extraction refusal."""
        operand = None
        try:
            operand = _DynamicOperand.read(reference.call)
            base = operand.base(self.discovery.imports, source)
        except (TypeError, ValueError, ImportError) as error:
            return operand, None, reference.refusal or str(error)
        target = self.target(*base) if base is not None else None
        return operand, target, reference.refusal

    def edges(self, source: str, references: Iterable[_DynamicImport]) -> Iterator[Edge]:
        """Resolve dynamic imports, preserving extraction findings for the graph check."""
        path = Path(source)
        for reference in references:
            operand, target, failure = self.resolve(path, reference)
            call = reference.call
            if failure is not None:
                self.evidence.unresolved.append(unresolved(
                    source, call.lineno, failure, f"dynamic import not measured: {failure}",
                    reference=UnresolvedReference(
                        kind="import", operand=".".join(callee_parts(call.func)),
                        possible_targets=self.possible(path, operand, target), extraction_finding=True,
                    ),
                ))
            elif target is not None:
                edge = Edge(source, target, call.lineno)
                self.evidence.loads[_call_site(source, call)] = edge
                yield edge


def _computed_import_targets(
    resolver: _DynamicResolver, source: Path, suffix: str | None,
) -> tuple[str, ...]:
    """Resolve the dotted and file-local names compatible with a computed import."""
    known_names = _dynamic_names(resolver, source)
    directories = resolver.discovery.imports.directories(source)
    return tuple(sorted({
        target for name in known_names if (not suffix or name.endswith(f".{suffix}"))
        if (target := resolver.target(name, directories)) is not None
    }))


def _dynamic_names(resolver: _DynamicResolver, source: Path) -> set[str]:
    local = {
        path.stem for value in resolver.paths.values()
        if (path := Path(value)).parent == source.parent and path.suffix == ".py"
    }
    return local.union(*resolver.identities.values())


@dataclass(frozen=True)
class _PythonSource:
    imports: list[ast.Import | ast.ImportFrom]
    positions: dict[str, int]
    refusals: dict[str, str]
    references: list[_LoaderReference]
    dynamic_imports: list[_DynamicImport]
    sole_imports: dict[str, str]
    bindings: _DynamicBindings


def _extract_python(
    root: Path, source: str, *,
    discovery: _PythonDiscovery | None = None, providers: dict[str, str] | None = None,
) -> _PythonSource:
    """Read imports and dynamic loader references together with their source binding context."""
    tree, table = parse_source(root, source)
    nodes = list(ast.walk(tree))
    imports = [node for node in nodes if isinstance(node, _IMPORTS)]
    if discovery is None:
        discovery = _PythonDiscovery(PythonImports(root, (".",)), _repository_finder())
    bindings = _DynamicBindings(tree, table, nodes, imports)
    return _PythonSource(
        imports, _loader_import_positions(tree), _loader_binding_refusals(table, nodes, imports),
        list(_loader_references(tree)),
        list(bindings.calls(discovery, Path(source), providers)),
        _sole_imports(table, imports),
        bindings,
    )


def _outgoing_dynamic_imports(
    root: Path, path: str, calls: Iterable[_DynamicImport],
) -> Iterator[tuple[str, str, str]]:
    imports = PythonImports(root, (".",))
    for reference in calls:
        base = _dynamic_import_base(imports, Path(path), reference)
        if base is None:
            raise ValueError(f"line {reference.call.lineno}: relative dynamic import has no package")
        yield path, "import", base[0]


def _outgoing_path_loads(
    path: str, references: Iterable[_LoaderReference],
) -> Iterator[tuple[str, str, str]]:
    for reference in references:
        if reference.call is not None and reference.target in _PATH_LOADERS:
            arguments = _loader_arguments(reference.call, reference.target)
            target = _string_literal(arguments.get(_PATH_LOADERS[reference.target][1]))
            if target is None:
                raise ValueError(f"line {reference.node.lineno}: path-load target is computed")
            yield path, "path-load", target


def measure_outgoing_edges(root: Path, path: str) -> Iterator[tuple[str, str, str]]:
    """List the imports and path loads one file declares, refusing a target it computes."""
    facts = _extract_python(root, path)
    for node in facts.imports:
        prefix = ""
        if isinstance(node, ast.ImportFrom):
            module = f"{node.module}." if node.module else ""
            prefix = "." * node.level + module
        for alias in node.names:
            yield path, "import", prefix + alias.name
    yield from _outgoing_dynamic_imports(root, path, facts.dynamic_imports)
    yield from _outgoing_path_loads(path, facts.references)


def _register_source(lexical: _GeneralityPython, source: str, tree: ast.Module) -> None:
    try:
        lexical.register_module(source, tree)
    except RecursionError as error:
        raise SourceReadError(f"{source}: {error}") from error


def _python_edges(imports: PythonImports, *, inputs: _PythonGraphInputs) -> Iterator[Edge]:
    python_modules = inputs.python_modules
    identities = imports.identities(python_modules)
    lexical = _GeneralityPython(ShapeSources(imports.root, {}, python_import_roots=imports.roots))
    discovery = lexical.discovery
    paths = {str(imports.root / module): module for module in python_modules}
    dynamic = _DynamicResolver(discovery, paths, identities, inputs.evidence)
    sources: dict[str, _PythonSource] = {}
    for source in sorted(python_modules):
        try:
            facts = _extract_python(imports.root, source, discovery=discovery, providers=paths)
            _register_source(lexical, source, facts.bindings.tree)
        except SourceReadError as error:
            inputs.evidence.reader_refusals.append(error.refusal(source))
        else:
            sources[source] = facts
    lexical.link_outer_names()
    launches = _ProjectLaunches(sources, identities, inputs.contracts)
    for source, facts in sources.items():
        yield from dynamic.edges(source, facts.dynamic_imports)
        inputs.evidence.unresolved.extend(
            _from_loader_diagnostics(source, facts.imports, inputs.literal_paths),
        )
        yield from _path_loads(discovery, source, facts, inputs)
        yield from _launch_edges(source, imports.root, facts, inputs, launches.entries(source))
    supplies = _NameSupplies(lexical, inputs.evidence.loads)
    for source in sources:
        yield from _ModuleSelections(supplies, inputs.evidence, source).edges(paths)


def measure_edges(
    graph: GraphSource, sources: list[str], _prepared: GraphRows | None,
) -> Iterator[Edge]:
    """Resolve Python module references and retain diagnostics when a target remains unknown."""
    imports = PythonImports.from_repository(graph.root, graph.evidence.python_import_roots)
    module_files = {head + suffix: head for head, suffix in itertools.product(_LOADER_HEADS, all_suffixes())}
    shadow_modules: dict[str, str] = {}
    for module in graph.modules:
        path = Path(module)
        heads = _LOADER_HEADS.intersection(path.parts[:-1])
        if path.name in module_files:
            heads.add(module_files[path.name])
        for head in heads:
            shadow_modules.setdefault(head, module)
    return _python_edges(
        imports,
        inputs=_PythonGraphInputs(
            contracts=graph.commands,
            python_modules=sources,
            literal_paths=graph.paths,
            shadow_modules=shadow_modules,
            evidence=graph.evidence,
        ),
    )


@dataclass(frozen=True)
class _ImportedSymbol:
    source: str
    statement: ast.ImportFrom | str
    members: tuple[str, ...]

    @classmethod
    def from_import(
        cls, path: str, statement: ast.Import | ast.ImportFrom, item: ast.alias,
    ) -> tuple[str, _ImportedSymbol]:
        if isinstance(statement, ast.ImportFrom):
            return item.asname or item.name, cls(path, statement, (item.name,))
        module = item.name if item.asname else item.name.partition(".")[0]
        return item.asname or module, cls(path, module, ())


@dataclass(frozen=True)
class _ShimClass:
    source: str
    node: ast.ClassDef

    @cached_property
    def members(self) -> dict[str, _ShimValue]:
        tree = ast.Module(body=self.node.body, type_ignores=[])
        return _shim_python_bindings(self.source, tree)[0]


@dataclass(eq=False)
class _ShimTypeTarget:
    name: str
    namespace: Mapping[str, _ShimValue]


type _ShimBinding = bool | _ImportedSymbol | _ShimClass | _ShimTypeTarget | None
type _ShimValue = _ShimBinding | tuple[_ShimBinding, ...]
type _ShimOutcome = _ShimBinding | str
_PYTHON_BUILTINS = dict.fromkeys(vars(builtins), False)


def _shim_python_tree(source: Path, path: str) -> list[tuple[str, ast.Module]]:
    return [(path, read_python(path, source).tree)]


def _shim_assignment(
    statement: ast.stmt,
) -> tuple[list[ast.expr], ast.expr | None]:
    match statement:
        case ast.Assign(targets=targets, value=value):
            return targets, value
        case (
            ast.TypeAlias(name=target, value=value)
            | ast.AnnAssign(target=target, value=ast.expr() as value)
        ):
            return [target], value
        case ast.AugAssign(target=target):
            return [target], None
        case ast.Expr(value=value):
            return [], value
    return [], None


def _shim_expression_outcomes(value: ast.expr | None, *, dotted: bool) -> Iterator[_ShimOutcome]:
    match value:
        case ast.IfExp(body=body, orelse=orelse):
            choices = [body, orelse]
        case ast.BoolOp(values=choices):
            pass
        case ast.NamedExpr(value=inner):
            choices = [inner]
        case _:
            yield _shim_operand(value, dotted=dotted)
            return
    for choice in choices:
        yield from _shim_expression_outcomes(choice, dotted=dotted)


def _shim_operand(value: ast.expr | None, *, dotted: bool) -> _ShimOutcome:
    match value:
        case ast.Name(id=name):
            return name
        case ast.Attribute() if dotted:
            return ".".join(callee_parts(value)) or False
    return isinstance(value, ast.Lambda)


def _shim_named_bindings(node: ast.AST) -> Iterator[tuple[str, tuple[_ShimOutcome, ...]]]:
    if isinstance(node, ast.Lambda):
        return
    for child in ast.iter_child_nodes(node):
        yield from _shim_named_bindings(child)
    if isinstance(node, ast.NamedExpr):
        yield node.target.id, tuple(dict.fromkeys(_shim_expression_outcomes(node.value, dotted=False)))


def _shim_assignments(statement: ast.stmt) -> Iterator[tuple[str, tuple[_ShimOutcome, ...]]]:
    targets, value = _shim_assignment(statement)
    if value is not None:
        yield from _shim_named_bindings(value)
    choices = _shim_expression_outcomes(value, dotted=isinstance(statement, ast.TypeAlias))
    outcomes = tuple(dict.fromkeys(choices))
    for target in targets:
        for name in assignment_names(target):
            yield name, outcomes if isinstance(target, ast.Name) else (False,)


def _shim_ordinary_bindings(
    path: str, statement: ast.stmt,
) -> Iterator[tuple[str, tuple[_ShimOutcome, ...]]]:
    match statement:
        case ast.FunctionDef(name=name) | ast.AsyncFunctionDef(name=name):
            yield name, (True,)
        case ast.ClassDef(name=name):
            yield name, (_ShimClass(path, statement),)
        case _:
            yield from _shim_assignments(statement)


def _shim_import_bindings(
    path: str, statement: ast.Import | ast.ImportFrom, exported: set[str], names: dict[str, _ShimValue],
) -> Iterator[tuple[compat_shims.Finding, _ShimValue]]:
    for item in statement.names:
        name, binding = _ImportedSymbol.from_import(path, statement, item)
        names[name] = binding
        if binding.members and name != item.name and name in exported:
            yield compat_shims.Finding(path, statement.lineno, name, item.name), binding


def _shim_python_bindings(
    path: str, tree: ast.Module,
) -> tuple[dict[str, _ShimValue], list[tuple[compat_shims.Finding, _ShimValue]]]:
    names: dict[str, _ShimValue] = {}
    candidates: list[tuple[compat_shims.Finding, _ShimValue]] = []
    exported = declared_exports(tree)
    for statement in tree.body:
        if isinstance(statement, ast.Import | ast.ImportFrom):
            candidates.extend(_shim_import_bindings(path, statement, exported, names))
        elif isinstance(statement, ast.Delete):
            for target in statement.targets:
                for name in assignment_names(target):
                    names.pop(name, None)
        else:
            candidates.extend(_record_shim_bindings(path, statement, names))
    return names, candidates


def _shim_merge_bindings(bindings: Iterable[_ShimValue]) -> _ShimValue:
    flat: list[_ShimBinding] = []
    for binding in bindings:
        if isinstance(binding, tuple):
            flat.extend(binding)
        else:
            flat.append(binding)
    unique = tuple(dict.fromkeys(flat))
    if len(unique) == 1:
        return unique[0]
    return unique


def _shim_member(binding: _ShimValue, member: str) -> _ShimValue:
    match binding:
        case _ImportedSymbol():
            return replace(binding, members=(*binding.members, member))
        case _ShimClass():
            return binding.members.get(member)
        case tuple():
            return _shim_merge_bindings(_shim_member(item, member) for item in binding)
        case None:
            return None
    return False


def _record_shim_bindings(
    path: str, statement: ast.stmt, names: dict[str, _ShimValue],
) -> Iterator[tuple[compat_shims.Finding, _ShimValue]]:
    for name, outcomes in _shim_ordinary_bindings(path, statement):
        bindings: list[_ShimValue] = []
        for original in outcomes:
            if isinstance(original, str):
                binding = (_ShimTypeTarget(original, names) if isinstance(statement, ast.TypeAlias)
                           else names.get(original, _PYTHON_BUILTINS.get(original)))
                if original != name:
                    yield compat_shims.Finding(path, statement.lineno, name, original), binding
                bindings.append(binding)
            else:
                bindings.append(original)
        names[name] = _shim_merge_bindings(bindings)


def _shim_import_search(discovery: _PythonDiscovery, name: str, directories: list[str]) -> ModuleSpec | None:
    spec = BuiltinImporter.find_spec(name) or FrozenImporter.find_spec(name)
    external = [directory for directory in sys.path if Path(directory).is_absolute()]
    return spec or discovery.spec(name, [*directories, *external])


def _shim_module_spec(
    discovery: _PythonDiscovery, reference: _ImportedSymbol,
) -> tuple[str, ModuleSpec | None]:
    if isinstance(reference.statement, str):
        directories = discovery.imports.directories(Path(reference.source))
        return reference.statement, _shim_import_search(discovery, reference.statement, directories)
    base = _from_base(discovery.imports, Path(reference.source), reference.statement)
    if base is None:
        return "", None
    name, directories = base
    if reference.statement.level:
        return name, discovery.spec(name, directories)
    return name, _shim_import_search(discovery, name, directories)


def _external_shim_binding(spec: ModuleSpec, target: str) -> bool | None:
    if spec.origin is None or not spec.origin.endswith(SourceLanguage.PYTHON.suffix):
        return None
    try:
        (_, tree), = _shim_python_tree(Path(spec.origin), spec.origin)
    except (OSError, SyntaxError, ValueError, RecursionError):
        return None
    bindings, _ = _shim_python_bindings(spec.origin, tree)
    return False if bindings.get(target) is not None else None


def _repository_shim_module(spec: ModuleSpec) -> bool:
    inventory = current_inventory.get()
    if spec.has_location and spec.origin is not None:
        return inventory.source(spec.origin) is not None
    locations = spec.submodule_search_locations or ()
    return any(inventory.source(directory) is not None for directory in locations)


def _external_shim_target(module: str, spec: ModuleSpec, target: str) -> bool | None:
    loaded = sys.modules.get(module)
    if loaded is not None and target in vars(loaded):
        return False
    return _external_shim_binding(spec, target)


@dataclass(frozen=True)
class _ShimResolver:
    discovery: _PythonDiscovery
    modules: dict[str, dict[str, _ShimValue]]

    def lookup(self, binding: ModuleSpec | _ShimValue, members: Sequence[str]) -> _ShimValue:
        """Walk a dotted name through packages and locally defined objects."""
        for name in members:
            if not isinstance(binding, ModuleSpec):
                binding = _shim_member(binding, name)
                continue
            namespace = self.modules.get(binding.origin or "", {})
            if name in namespace:
                binding = namespace[name]
            else:
                binding = self.discovery.spec(name, binding.submodule_search_locations)
        return False if isinstance(binding, ModuleSpec) else binding

    def resolve(self, reference: _ImportedSymbol | _ShimTypeTarget) -> _ShimValue:
        if isinstance(reference, _ShimTypeTarget):
            root, *members = reference.name.split(".")
            return self.lookup(reference.namespace.get(root, _PYTHON_BUILTINS.get(root)), members)
        module, spec = _shim_module_spec(self.discovery, reference)
        if spec is None:
            return None
        if _repository_shim_module(spec):
            return self.lookup(spec, reference.members)
        if isinstance(reference.statement, str):
            return False
        return _external_shim_target(module, spec, reference.members[0])


def _shim_python_target(
    binding: _ShimValue, resolver: _ShimResolver,
) -> bool | None:
    seen = set()
    pending = {binding}
    results: set[bool | None] = set()
    while pending:
        current = pending.pop()
        seen.add(current)
        match current:
            case tuple():
                pending.update(current)
            case _ImportedSymbol() | _ShimTypeTarget():
                pending.add(resolver.resolve(current))
            case _ShimClass() | True:
                return True
            case _:
                results.add(current)
        pending.difference_update(seen)
    return False if results == {False} else None


def measure_compat_shims(
    context: compat_shims.Source, files: list[str],
) -> tuple[list[compat_shims.Finding], list[comments.ReadError]]:
    """Find forwarding imports, assignments, and direct type aliases by static inspection."""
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
    resolver = _ShimResolver(discovery, modules)
    for row, binding in candidates:
        match _shim_python_target(binding, resolver):
            case True:
                findings.append(row)
            case None:
                errors.append(row.unmeasured())
    return findings, errors


type _GeneralityBinding = ast.stmt | ast.expr | ast.arg | _GeneralityImport | None
type _GeneralityTarget = _GeneralityBinding | _GeneralityInstance


@dataclass(eq=False)
class _GeneralityScope:
    path: str
    parent: _GeneralityScope | None = None
    owner: ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef | None = None
    bindings: dict[str, list[_GeneralityBinding]] = field(default_factory=lambda: defaultdict(list))
    globals: set[str] = field(default_factory=set)
    nonlocals: set[str] = field(default_factory=set)
    imported_modules: set[str] = field(default_factory=set)

    def qualified(self, name: str) -> str:
        if self.owner is None:
            return name
        assert self.parent is not None
        return self.parent.qualified(f"{self.owner.name}.{name}")

    def module(self) -> _GeneralityScope:
        scope = self
        while scope.parent is not None:
            scope = scope.parent
        return scope

    def lexical_parent(self) -> _GeneralityScope | None:
        scope = self.parent
        while scope and isinstance(scope.owner, ast.ClassDef):
            scope = scope.parent
        return scope

    def imports_name(self, name: str) -> bool:
        """Tell whether an explicit import or a star can supply this binding."""
        return any(isinstance(binding, _GeneralityImport) for binding in self.sources(name))

    def sources(self, name: str) -> Sequence[_GeneralityBinding]:
        """Give every binding of a name in this scope, or the star imports that can bind it."""
        return self.bindings.get(name) or [
            replace(star, name=name) for star in self.bindings.get("*", [])
            if isinstance(star, _GeneralityImport)
        ]

    def lookup(self, name: str) -> tuple[_GeneralityScope, _GeneralityBinding]:
        if name in self.globals:
            return self.module().lookup(name)
        if name not in self.nonlocals and name in self.bindings:
            items = self.bindings[name]
            return self, items[0] if len(items) == 1 else None
        scope = self.lexical_parent()
        return scope.lookup(name) if scope else (self, None)


@dataclass(frozen=True)
class _GeneralityInstance:
    cls: ast.ClassDef


@dataclass(frozen=True)
class _GeneralityImport:
    module: str
    directories: tuple[str, ...]
    name: str = ""


def _generality_positional(args: ast.arguments) -> list[Parameter]:
    positional = [*args.posonlyargs, *args.args]
    kinds = [Parameter.POSITIONAL_ONLY if index < len(args.posonlyargs) else Parameter.POSITIONAL_OR_KEYWORD
             for index in range(len(positional))]
    defaults = [Parameter.empty] * (len(positional) - len(args.defaults)) + args.defaults
    return [
        Parameter(arg.arg, kind, default=default)
        for arg, kind, default in zip(positional, kinds, defaults, strict=True)
    ]


def _generality_signature(args: ast.arguments) -> Signature:
    parameters = _generality_positional(args)
    if args.vararg:
        parameters.append(Parameter(args.vararg.arg, Parameter.VAR_POSITIONAL))
    parameters.extend(
        Parameter(arg.arg, Parameter.KEYWORD_ONLY, default=Parameter.empty if default is None else default)
        for arg, default in zip(args.kwonlyargs, args.kw_defaults, strict=True)
    )
    if args.kwarg:
        parameters.append(Parameter(args.kwarg.arg, Parameter.VAR_KEYWORD))
    return Signature(parameters)


def _generality_defaults(signature: Signature) -> dict[str, bool]:
    return {
        name: parameter.default is not Parameter.empty for name, parameter in signature.parameters.items()
        if parameter.kind not in (Parameter.VAR_POSITIONAL, Parameter.VAR_KEYWORD)
    }


def _generality_literal(node: ast.expr) -> str | None:
    try:
        return repr(ast.literal_eval(node))
    except (ValueError, TypeError):
        return None


class _PythonBindingSource(Protocol):
    @property
    def root(self) -> Path:
        ...

    @property
    def python_import_roots(self) -> tuple[str, ...]:
        ...


class _GeneralityPython(AstWalker):
    def __init__(self, source: _PythonBindingSource) -> None:
        self.imports = PythonImports(source.root, source.python_import_roots)
        self.discovery = _PythonDiscovery(self.imports, _repository_finder())
        self.modules: dict[str, _GeneralityScope] = {}
        self.trees: dict[str, ast.Module] = {}
        self.imported: dict[str, list[tuple[ast.Import | ast.ImportFrom, ast.alias, _GeneralityImport]]] = (
            defaultdict(list)
        )
        self.scopes: dict[_Function | ast.ClassDef, _GeneralityScope] = {}
        self.positions: dict[_Function | ast.ClassDef, _GeneralityScope] = {}
        self.functions: dict[_Function, Signature] = {}
        self.classes: dict[ast.ClassDef, _GeneralityScope] = {}
        self.tables: dict[ast.Dict, generality.Definition] = {}
        self.expressions: list[tuple[_GeneralityScope, ast.expr]] = []
        self.value_references: list[tuple[_GeneralityScope, ast.Name | ast.Attribute]] = []
        self.annotations: list[tuple[_GeneralityScope, ast.AnnAssign]] = []
        self.lexical: dict[ast.AST, _GeneralityScope] = {}

    @override
    def walk(self, node: ast.AST) -> None:
        self.lexical[node] = self.scope
        super().walk(node)

    def register_module(self, path: str, tree: ast.Module) -> None:
        self.trees[path] = tree
        self.scope = _GeneralityScope(path)
        self.modules[str(self.imports.root / path)] = self.scope
        self.walk(tree)

    def link_outer_names(self) -> None:
        """Mark each module or enclosing name that a nested scope rebinds."""
        for scope in self.scopes.values():
            for name in scope.bindings.keys() & (scope.globals | scope.nonlocals):
                owner, _ = scope.lookup(name)
                owner.bindings[name].append(None)

    @override
    def _walk_children(self, node: ast.AST) -> None:
        match node:
            case (
                ast.ExceptHandler(name=str(name)) | ast.MatchAs(name=str(name))
                | ast.MatchStar(name=str(name)) | ast.MatchMapping(rest=str(name))
            ):
                self.scope.bindings[name].append(None)
        super()._walk_children(node)

    def _visit_scope(
        self, node: _Function | ast.ClassDef, body: list[ast.stmt], arguments: Sequence[ast.arg] = (),
    ) -> None:
        previous = self.scope
        self.scope = self.scopes[node] = _GeneralityScope(previous.path, previous, node)
        for arg in arguments:
            self.scope.bindings[arg.arg].append(arg)
        for statement in body:
            self.walk(statement)
        self.scope = previous

    def _visit_function(self, node: _Function) -> None:
        self.scope.bindings[node.name].append(node)
        self.positions[node] = self.scope
        args = node.args
        for expression in (*node.decorator_list, *args.defaults, *filter(None, args.kw_defaults)):
            self.walk(expression)
        self.functions[node] = _generality_signature(args)
        arguments = [*args.posonlyargs, *args.args, *args.kwonlyargs]
        arguments.extend(arg for arg in (args.vararg, args.kwarg) if arg)
        self._visit_scope(node, node.body, arguments)

    def _class_def(self, node: ast.ClassDef) -> None:
        self.scope.bindings[node.name].append(node)
        self.classes[node] = self.scope
        self.positions[node] = self.scope
        for expression in (*node.bases, *node.decorator_list, *(item.value for item in node.keywords)):
            self.walk(expression)
        self._visit_scope(node, node.body)

    def _global(self, node: ast.Global) -> None:
        if self.scope.parent is not None:
            self.scope.globals.update(node.names)

    def _nonlocal(self, node: ast.Nonlocal) -> None:
        self.scope.nonlocals.update(node.names)

    def _lambda(self, node: ast.Lambda) -> None:
        self.walk(node.args)
        previous = self.scope
        self.scope = _GeneralityScope(previous.path, previous)
        for child in ast.iter_child_nodes(node.args):
            if isinstance(child, ast.arg):
                self.scope.bindings[child.arg].append(None)
        self.walk(node.body)
        self.scope = previous

    def _visit_comprehension(
        self, node: ast.ListComp | ast.SetComp | ast.DictComp | ast.GeneratorExp,
    ) -> None:
        previous = self.scope
        self.walk(node.generators[0].iter)
        self.scope = _GeneralityScope(previous.path, previous)
        for index, generator in enumerate(node.generators):
            if index:
                self.walk(generator.iter)
            self.walk(generator.target)
            for condition in generator.ifs:
                self.walk(condition)
        values = (node.key, node.value) if isinstance(node, ast.DictComp) else (node.elt,)
        for value in values:
            self.walk(value)
        self.scope = previous

    def _name(self, node: ast.Name) -> None:
        match node.ctx:
            case ast.Load():
                self.value_references.append((self.scope, node))
            case ast.Del():
                self.scope.bindings[node.id].append(node)
            case _:
                self.scope.bindings[node.id].append(None)

    def _attribute_node(self, node: ast.Attribute) -> None:
        if isinstance(node.ctx, ast.Load):
            self.value_references.append((self.scope, node))
        self.walk(node.value)

    def _visit_assignment(self, targets: list[ast.expr], value: ast.expr | None) -> None:
        for target in targets:
            if isinstance(target, ast.Name):
                self.scope.bindings[target.id].append(value)
                if isinstance(value, ast.Dict):
                    self.tables[value] = self.definition(self.scope, target, target.id)
            else:
                self.walk(target)
        if value is not None:
            self.walk(value)

    def _assign(self, node: ast.Assign | ast.AnnAssign) -> None:
        match node:
            case ast.Assign(targets=targets, value=value):
                self._visit_assignment(targets, value)
            case ast.AnnAssign():
                self.annotations.append((self.scope, node))
                if node.value is not None or isinstance(self.scope.owner, _Function):
                    self._visit_assignment([node.target], node.value)

    def _import(self, node: ast.Import) -> None:
        directories = tuple(self.imports.directories(Path(self.scope.path)))
        for item in node.names:
            self.scope.imported_modules.add(item.name)
            first = item.name.partition(".")[0]
            imports = self.scope.bindings[item.asname or first]
            binding = _GeneralityImport(item.name, directories)
            self.imported[self.scope.path].append((node, item, binding))
            if not item.asname:
                binding = _GeneralityImport(first, directories)
            if binding not in imports:
                imports.append(binding)

    def _import_from(self, node: ast.ImportFrom) -> None:
        base = _from_base(self.imports, Path(self.scope.path), node)
        if base is not None:
            module, directories = base
            for item in node.names:
                binding = _GeneralityImport(module, tuple(directories), item.name)
                self.imported[self.scope.path].append((node, item, binding))
                self.scope.bindings[item.asname or item.name].append(binding)

    def _visit_use(self, node: ast.expr) -> None:
        self.expressions.append((self.scope, node))
        self._walk_children(node)

    def _call(self, node: ast.Call) -> None:
        self.expressions.append((self.scope, node))
        match node.func:
            case ast.Attribute(value=receiver):
                self.walk(receiver)
            case ast.Name():
                pass
            case expression:
                self.walk(expression)
        for operand in (*node.args, *node.keywords):
            self.walk(operand)

    _handlers: ClassVar[NodeHandlers] = syntax_handlers(
        _visit_function, _class_def, _assign, _call,
    ) | {
        ast.Global: _global,
        ast.Nonlocal: _nonlocal,
        ast.Lambda: _lambda,
        ast.ListComp: _visit_comprehension,
        ast.SetComp: _visit_comprehension,
        ast.DictComp: _visit_comprehension,
        ast.GeneratorExp: _visit_comprehension,
        ast.Name: _name,
        ast.Attribute: _attribute_node,
        ast.Import: _import,
        ast.ImportFrom: _import_from,
        ast.Subscript: _visit_use,
        ast.Compare: _visit_use,
    }

    @staticmethod
    def definition(scope: _GeneralityScope, node: ast.stmt | ast.expr, name: str) -> generality.Definition:
        return generality.Definition(scope.path, node.lineno, scope.qualified(name))

    def _import_scope(self, binding: _GeneralityImport) -> _GeneralityScope | None:
        origin = self.discovery.origin(binding.module, binding.directories)
        return self.modules.get(origin) if origin is not None else None

    def _imported(self, binding: _GeneralityImport, seen: frozenset[_SeenBinding]) -> _GeneralityTarget:
        scope = self._import_scope(binding)
        if scope is None or not binding.name:
            return binding
        _, value = scope.lookup(binding.name)
        return self.resolve(scope, value, seen) if value is not None else binding

    def _attribute(
        self, scope: _GeneralityScope, node: ast.Attribute, seen: frozenset[_SeenBinding],
    ) -> _GeneralityTarget:
        owner = self.resolve(scope, node.value, seen)
        if isinstance(owner, _GeneralityImport):
            module = f"{owner.module}.{owner.name}" if owner.name else owner.module
            return self._imported(_GeneralityImport(module, owner.directories, node.attr), seen)
        if isinstance(owner, _GeneralityInstance):
            owner = owner.cls
        if isinstance(owner, ast.ClassDef):
            bindings = self.scopes[owner].bindings.get(node.attr, [])
            if len(bindings) == 1:
                return self.resolve(self.scopes[owner], bindings[0], seen)
        return None

    def _parameter_type(
        self, scope: _GeneralityScope, arg: ast.arg, seen: frozenset[_SeenBinding],
    ) -> _GeneralityTarget:
        function = scope.owner
        parent = scope.parent
        assert parent is not None
        assert isinstance(function, _Function)
        owner = parent.owner
        args = [*function.args.posonlyargs, *function.args.args]
        if isinstance(owner, ast.ClassDef) and arg in args[:1] and not self._static(function):
            return self._receiver(function, owner)
        return self._instance(parent, arg.annotation, seen)

    @staticmethod
    def _receiver(function: _Function, owner: ast.ClassDef) -> ast.ClassDef | _GeneralityInstance:
        decorators = {callee_parts(decorator)[-1:] for decorator in function.decorator_list}
        return owner if ("classmethod",) in decorators else _GeneralityInstance(owner)

    def _instance(
        self, scope: _GeneralityScope, expression: ast.expr | None, seen: frozenset[_SeenBinding],
    ) -> _GeneralityInstance | None:
        expression = expression.value if isinstance(expression, ast.Subscript) else expression
        resolved = self.resolve(scope, expression, seen)
        return _GeneralityInstance(resolved) if isinstance(resolved, ast.ClassDef) else None

    @staticmethod
    def _static(function: _Function) -> bool:
        return any(
            callee_parts(decorator)[-1:] == ("staticmethod",) for decorator in function.decorator_list
        )

    def resolve(
        self, scope: _GeneralityScope, node: _GeneralityBinding, seen: frozenset[_SeenBinding] = frozenset(),
    ) -> _GeneralityTarget:
        key = (scope, id(node))
        if key in seen:
            return None
        return self._resolve_node(scope, node, seen | {key})

    def _resolve_node(
        self, scope: _GeneralityScope, node: _GeneralityBinding, seen: frozenset[_SeenBinding],
    ) -> _GeneralityTarget:
        match node:
            case ast.Name(id=name):
                owner, value = scope.lookup(name)
                return self.resolve(owner, value, seen)
            case ast.Attribute():
                return self._attribute(scope, node, seen)
            case ast.arg():
                return self._parameter_type(scope, node, seen)
            case _GeneralityImport():
                return self._imported(node, seen)
            case ast.Call(func=target):
                return self._instance(scope, target, seen)
        return node

    def _table_lookup(self, scope: _GeneralityScope, node: ast.expr) -> None:
        match node:
            case ast.Subscript(value=table, ctx=ast.Load()):
                self._record_table(scope, table)
            case ast.Call(func=ast.Attribute(value=table, attr=method)) if method in (
                DICT_GET, dict.pop.__name__, dict.setdefault.__name__,
            ):
                self._record_table(scope, table)
            case ast.Compare(ops=ops, comparators=operands):
                for operator, table in zip(ops, operands, strict=True):
                    if isinstance(operator, (ast.In, ast.NotIn)):
                        self._record_table(scope, table)

    def _record_table(self, scope: _GeneralityScope, table: ast.expr) -> None:
        literal = self.resolve(scope, table)
        if isinstance(literal, ast.Dict) and len(literal.keys) == 1 and literal.keys[0] is not None:
            self.lookups.add(self.tables.get(literal) or self.definition(scope, literal, "<dict literal>"))

    def _call_signature(self, scope: _GeneralityScope, target: _Function, expression: ast.expr) -> Signature:
        declared = self.functions[target]
        if not isinstance(self.positions[target].owner, ast.ClassDef) or self._static(target):
            return declared
        if self._unbound_method(scope, target, expression):
            return declared
        return declared.replace(parameters=list(declared.parameters.values())[1:])

    def _unbound_method(self, scope: _GeneralityScope, target: _Function, expression: ast.expr) -> bool:
        if not isinstance(expression, ast.Attribute):
            return False
        receiver = self.resolve(scope, expression.value)
        return isinstance(receiver, ast.ClassDef) and not any(
            callee_parts(decorator)[-1:] == ("classmethod",) for decorator in target.decorator_list
        )

    def _call_definition(self, target: _GeneralityTarget) -> _Function | None:
        if isinstance(target, ast.ClassDef):
            methods = self.scopes[target].bindings.get("__init__", [])
            target = methods[0] if len(methods) == 1 else None
        return target if isinstance(target, (ast.FunctionDef, ast.AsyncFunctionDef)) else None

    def _record_call(self, scope: _GeneralityScope, call: ast.Call, result: generality.Measurement) -> None:
        target = self.resolve(scope, call.func)
        if isinstance(target, ast.IfExp):
            self._computed_call(scope, target, result, call)
            return
        definition = self._call_definition(target)
        if definition in self.calls:
            assert definition is not None
            self._record_arguments(scope, call, definition)
        elif _generality_unpacked(call) and not callee_parts(call.func):
            result.unavailable(self.definition(scope, call, "<call>"), "computed call target")

    def _record_arguments(self, scope: _GeneralityScope, call: ast.Call, definition: _Function) -> None:
        info = self.calls[definition]
        if _generality_unpacked(call):
            info.unresolved = "unpacked arguments"
            return
        signature = self._call_signature(scope, definition, call.func)
        try:
            keywords = {str(kw.arg): kw.value for kw in call.keywords}
            bound = signature.bind(*call.args, **keywords)
        except TypeError:
            info.unresolved = "unresolved argument binding"
            return
        info.arguments.append({
            name: _generality_literal(value) for name, value in bound.arguments.items()
            if name in info.defaults
        })

    def _possible_targets(
        self, scope: _GeneralityScope, expression: ast.expr, seen: set[_GeneralityTarget],
    ) -> Iterator[_Function]:
        target = self.resolve(scope, expression)
        if target in seen:
            return
        seen.add(target)
        if isinstance(target, ast.IfExp):
            yield from self._possible_targets(scope, target.body, seen)
            yield from self._possible_targets(scope, target.orelse, seen)
        elif (definition := self._call_definition(target)) is not None and definition in self.calls:
            yield definition

    def _computed_call(
        self, scope: _GeneralityScope, expression: ast.IfExp, result: generality.Measurement, call: ast.Call,
    ) -> None:
        targets = tuple(self._possible_targets(scope, expression, set()))
        for target in targets:
            self.calls[target].unresolved = "computed call target"
        if not targets:
            result.unavailable(self.definition(scope, call, "<call>"), "computed call target")

    def _base_class(self, scope: _GeneralityScope, expression: ast.expr) -> _GeneralityTarget:
        if isinstance(expression, ast.Subscript):
            expression = expression.value
        return self.resolve(scope, expression)

    def _protocol(self, cls: ast.ClassDef) -> bool:
        return any(
            isinstance(binding := self._base_class(self.classes[cls], base), _GeneralityImport)
            and binding.module in TYPING_MODULES
            and binding.name == TYPING_PROTOCOL
            for base in cls.bases
        )

    def _typed_implementations(self) -> Iterator[tuple[_GeneralityTarget, ast.ClassDef]]:
        protocols = {cls for cls in self.classes if self._protocol(cls)}
        for scope, annotation in self.annotations:
            protocol = self._base_class(scope, annotation.annotation)
            implementation = self.resolve(scope, annotation.value)
            if protocol in protocols and isinstance(implementation, _GeneralityInstance):
                yield protocol, implementation.cls

    def _implementation_counts(self) -> Counter[_GeneralityTarget]:
        relationships = {
            (self._base_class(scope, base), cls) for cls, scope in self.classes.items() for base in cls.bases
        }
        relationships.update(self._typed_implementations())
        return Counter(parent for parent, child in relationships if parent is not child)

    def _collect_implementations(self, result: generality.Measurement) -> None:
        implementations = self._implementation_counts()
        kind = "single_implementation"
        for cls, scope in self.classes.items():
            definition = self.definition(scope, cls, cls.name)
            if implementations[cls] == 1:
                result.findings.append(generality.Finding(definition, kind))

    def _collect_uses(self, result: generality.Measurement) -> None:
        for scope, node in self.expressions:
            self._table_lookup(scope, node)
            if isinstance(node, ast.Call):
                self._record_call(scope, node, result)
        for scope, node in self.value_references:
            target = self.resolve(scope, node)
            if isinstance(target, (ast.FunctionDef, ast.AsyncFunctionDef)) and target in self.calls:
                self.calls[target].record_value_reference()

    def collect(self, result: generality.Measurement) -> None:
        self.lookups: set[generality.Definition] = set()
        self.calls = {
            node: generality.Calls(
                self.definition(self.positions[node], node, node.name),
                {} if isinstance(owner := self.positions[node].owner, ast.ClassDef) and self._protocol(owner)
                else _generality_defaults(signature),
            )
            for node, signature in self.functions.items()
        }
        self._collect_uses(result)
        result.findings.extend(
            generality.Finding(definition, "single_entry_dispatch") for definition in self.lookups
        )
        self._collect_implementations(result)
        for info in self.calls.values():
            info.collect(result)


def _generality_unpacked(call: ast.Call) -> bool:
    return any(isinstance(arg, ast.Starred) for arg in call.args) or any(
        kw.arg is None for kw in call.keywords
    )


def measure_speculative_generality(
    context: generality.Source, files: list[str], result: generality.Measurement,
) -> None:
    """Collect Python definitions and calls that indicate whether generality is exercised."""
    trees, errors = comments.read_files(
        context.root, files, _shim_python_tree, (OSError, SyntaxError, ValueError, RecursionError),
    )
    result.errors.extend(errors)
    index = _GeneralityPython(context)
    for path, tree in trees:
        index.register_module(path, tree)
    index.collect(result)


_ENUM_AUTO_LOWERCASE = {"Enum": False, "StrEnum": True, "IntEnum": False, "Flag": False, "IntFlag": False}
type _EnumMembers = dict[ast.ClassDef, dict[str, str]]


def _enum_name(target: _GeneralityTarget) -> str | None:
    if isinstance(target, _GeneralityImport) and target.module == "enum":
        return target.name
    return None


def _enum_value_position(scope: _GeneralityScope) -> int | None:
    """Locate the constructor argument assigned to a member's value."""
    match scope.bindings.get("__new__"):
        case [ast.FunctionDef(args=args, body=body)]:
            parameters = [*args.posonlyargs, *args.args][1:]
            positions = {arg.arg: index for index, arg in enumerate(parameters)}
            for statement in body:
                match statement:
                    case ast.Assign(targets=[ast.Attribute(attr="_value_")], value=ast.Name(id=name)):
                        return positions.get(name)
    return None


def _enum_members(
    bindings: _GeneralityPython, cls: ast.ClassDef, *, auto_lowercase: bool,
) -> dict[str, str]:
    scope = bindings.scopes[cls]
    position = _enum_value_position(scope)
    members = {}
    for name, values in scope.bindings.items():
        match values:
            case [ast.expr() as expression] if not (name.startswith("_") and name.endswith("_")):
                auto_name = name.lower() if auto_lowercase else None
                literal = _enum_string(bindings, scope, expression, position, auto_name)
                members[name] = literal if literal is not None else f"{scope.path}:{scope.qualified(name)}"
    return members


def _enum_string(
    bindings: _GeneralityPython, scope: _GeneralityScope, expression: ast.expr,
    position: int | None, auto_name: str | None,
) -> str | None:
    match expression:
        case ast.Tuple(elts=items) if position is not None and position < len(items):
            return _string_literal(items[position])
        case ast.Call(func=func) if _enum_name(bindings.resolve(scope, func)) == "auto":
            return auto_name
    resolved = bindings.resolve(scope, expression)
    return _string_literal(resolved) if isinstance(resolved, ast.expr) else None


def _enum_definitions(bindings: _GeneralityPython) -> _EnumMembers:
    definitions = {}
    for cls, scope in bindings.classes.items():
        for base in cls.bases:
            name = _enum_name(bindings.resolve(scope, base))
            if name is not None and name in _ENUM_AUTO_LOWERCASE:
                default_auto = "_generate_next_value_" not in bindings.scopes[cls].bindings
                definitions[cls] = _enum_members(
                    bindings, cls, auto_lowercase=_ENUM_AUTO_LOWERCASE[name] and default_auto,
                )
    return definitions


@dataclass(frozen=True, eq=False)
class _EnumMember:
    owner: ast.ClassDef
    value: str
    token: str


_IDENTITY_OPERATIONS: dict[type[ast.cmpop], type[ast.cmpop]] = {
    ast.Is: ast.Eq,
    ast.IsNot: ast.NotEq,
}


_ITERATED_ARGUMENTS = {
    **dict.fromkeys(
        (all, any, enumerate, frozenset, iter, list, reversed, set, sorted, sum, tuple), slice(1),
    ),
    zip: slice(None),
    map: slice(1, None),
    filter: slice(1, None),
}


def _builtin_inputs(scope: _GeneralityScope, call: ast.Call) -> list[ast.expr] | None:
    """Return walked operands of a known non-mapping builtin, or None for an unresolved result."""
    match call.func:
        case ast.Name(id=name) if not scope.lookup(name)[0].sources(name):
            target = vars(builtins).get(name)
            if callable(target) and target in _ITERATED_ARGUMENTS:
                return call.args[_ITERATED_ARGUMENTS[target]]
            if isinstance(target, type) and not issubclass(target, Mapping):
                return []
    return None


def _walk_inputs(scope: _GeneralityScope, node: ast.AST) -> Iterator[ast.expr]:
    match node:
        case ast.For(iter=value) | ast.AsyncFor(iter=value) | ast.YieldFrom(value=value) | ast.Starred(
            value=value, ctx=ast.Load(),
        ):
            yield value
        case ast.ListComp() | ast.SetComp() | ast.DictComp() | ast.GeneratorExp():
            for generator in node.generators:
                yield generator.iter
        case ast.Call() if inputs := _builtin_inputs(scope, node):
            yield from inputs


class _EnumAnalysis:
    def __init__(
        self, bindings: _GeneralityPython, definitions: _EnumMembers,
        trees: Mapping[str, ast.Module], shapes: VariantShapes,
    ) -> None:
        self.bindings = bindings
        self.shapes = shapes
        self.members: dict[ast.ClassDef, dict[str, _EnumMember]] = {}
        self.by_value: dict[ast.ClassDef, dict[str, _EnumMember]] = {}
        self.labels: dict[str, str] = {}
        self.refs: dict[ast.expr, _EnumMember] = {}
        self.associations: dict[ast.Constant, _EnumMember | None] = {}
        self.var_enums: dict[tuple[_GeneralityScope, str], ast.ClassDef] = {}
        self.tables: dict[ast.expr, tuple[ast.expr, ...]] = {}
        self.proxies: dict[ast.Call, ast.Dict] = {}
        self._build_members(definitions)
        for scope, annotation in bindings.annotations:
            self._record_annotation(scope, annotation)
        for tree in trees.values():
            self._collect_declared_tables(tree)
        self._associate_dispatch()
        self.owned = self._owned_enums()

    def _build_members(self, definitions: _EnumMembers) -> None:
        for cls, values in definitions.items():
            scope = self.bindings.scopes[cls]
            members = {}
            by_value: dict[str, _EnumMember] = {}
            for name, value in values.items():
                token = f"\x00{scope.path}:{cls.lineno}:{scope.qualified(name)}"
                member = by_value.setdefault(value, _EnumMember(cls, value, token))
                members[name] = member
                self.labels[member.token] = value
            self.members[cls] = members
            self.by_value[cls] = by_value

    def _direct_member(self, scope: _GeneralityScope, node: ast.Attribute) -> _EnumMember | None:
        cls = self.bindings.resolve(scope, node.value)
        if cls is None and isinstance(node.value, ast.Name):
            owner, _binding = scope.lookup(node.value.id)
            match owner.sources(node.value.id):
                case [_GeneralityImport() as imported]:
                    cls = self.bindings.resolve(owner, imported)
        if isinstance(cls, ast.ClassDef) and cls in self.members:
            return self.members[cls].get(node.attr)
        return None

    def _member(self, node: ast.AST) -> _EnumMember | None:
        if not isinstance(node, ast.Attribute):
            return None
        scope = self.bindings.lexical[node]
        member = self._direct_member(scope, node)
        if member is None and node.attr == "value" and isinstance(node.value, ast.Attribute):
            return self._direct_member(scope, node.value)
        return member

    def _display(self, value: ast.expr) -> ast.expr:
        match value:
            case ast.Call(args=[ast.Dict() as display], keywords=[]):
                scope = self.bindings.lexical[value]
                match self.bindings.resolve(scope, value.func):
                    case _GeneralityImport(module="types", name="MappingProxyType"):
                        self.proxies[value] = display
                        return display
            case ast.Call(args=[argument], keywords=[]) if called_name(value) == _FROZENSET_NAME:
                return argument
        return value

    @staticmethod
    def _candidate_nodes(display: ast.expr) -> tuple[ast.expr, ...]:
        if isinstance(display, ast.Dict):
            return tuple(key for key in display.keys if key is not None)
        if isinstance(display, (ast.Tuple, ast.List, ast.Set)):
            return tuple(_display_elements(display))
        return ()

    def _collect_declared_tables(self, tree: ast.Module) -> None:
        for _, _, value in _declared_values(tree.body, self.tables.keys()):
            display = self._display(value)
            if isinstance(display, (ast.Tuple, ast.List, ast.Set)):
                self._record_table(display)

    def _record_table(self, display: ast.expr) -> None:
        nodes = self._candidate_nodes(display)
        self._associate_group(nodes)
        self.tables[display] = nodes

    def _record_annotation(self, scope: _GeneralityScope, node: ast.AnnAssign) -> None:
        if isinstance(node.target, ast.Name):
            cls = self.bindings.resolve(scope, node.annotation)
            if isinstance(cls, ast.ClassDef) and cls in self.members:
                self.var_enums[scope, node.target.id] = cls

    def _enum_type(self, scope: _GeneralityScope, node: ast.expr) -> ast.ClassDef | None:
        match node:
            case ast.Attribute(attr="value", value=base):
                return self._enum_type(scope, base)
            case ast.Name(id=name):
                owner, _source = scope.lookup(name)
                if cls := self.var_enums.get((owner, name)):
                    return cls
        resolved = self.bindings.resolve(scope, node)
        return resolved.cls if isinstance(resolved, _GeneralityInstance) else None

    def _unique_member(self, classes: Iterable[ast.ClassDef], value: str) -> _EnumMember | None:
        found = {self.by_value.get(cls, {}).get(value) for cls in classes}
        found.discard(None)
        return next(iter(found)) if len(found) == 1 else None

    def _is_variant_node(self, node: ast.expr | None) -> bool:
        return node in self.refs or isinstance(node, ast.Constant) and isinstance(node.value, str)

    def _associate_group(self, nodes: Sequence[ast.expr]) -> None:
        classes = set()
        for node in nodes:
            if member := self._member(node):
                self.refs[node] = member
                classes.add(member.owner)
        for node in nodes:
            self._associate_string(node, classes)

    def _associate_string(self, node: ast.expr, classes: Iterable[ast.ClassDef]) -> None:
        if not isinstance(node, ast.Constant) or not isinstance(node.value, str):
            return
        member = self._unique_member(classes, node.value)
        if member is not None:
            previous = self.associations.get(node, member)
            self.associations[node] = member if previous is member else None

    def _comparison_pairs(
        self, left: ast.expr, right: ast.expr, operation: ast.cmpop,
    ) -> Iterator[tuple[ast.expr, ast.expr]]:
        if isinstance(operation, (ast.In, ast.NotIn)):
            for display, other in ((right, left), (left, right)):
                if isinstance(display, (ast.Tuple, ast.List, ast.Set)):
                    elements = tuple(_display_elements(display))
                    self._associate_group(elements)
                    for element in elements:
                        yield other, element
                    return
        yield left, right

    def _associate_dispatch(self) -> None:
        subjects: dict[tuple[_GeneralityScope, str], list[ast.expr]] = defaultdict(list)
        for scope, expression in self.bindings.expressions:
            if isinstance(expression, ast.Compare):
                for left, right in self._comparisons(expression):
                    self._compare(scope, left, right, subjects)
        for literals in subjects.values():
            self._associate_group(literals)
        for node, scope in self.bindings.lexical.items():
            self._associate_node(scope, node)

    def _associate_node(self, scope: _GeneralityScope, node: ast.AST) -> None:
        match node, _selection_parts(node):
            case ast.Match(), _:
                values = tuple(_case_values(node))
                self._associate_group(values)
                if enum := self._enum_type(scope, node.subject):
                    self._associate_keys(values, enum)
            case ast.MatchMapping(), _:
                self._associate_group(tuple(node.keys))
            case ast.expr(), (ast.expr() as base, ast.expr() as key):
                self._selection(node.lineno, base, key)
            case _:
                for collection in _walk_inputs(scope, node):
                    self._selection(collection.lineno, collection, None)

    def _comparisons(self, node: ast.Compare) -> Iterator[tuple[ast.expr, ast.expr]]:
        left = node.left
        for operation, right in zip(node.ops, node.comparators, strict=True):
            if isinstance(operation, (ast.In, ast.NotIn)):
                self._selection(node.lineno, right, left)
            yield from self._comparison_pairs(left, right, operation)
            left = right

    def _compare(
        self, scope: _GeneralityScope, first: ast.expr, second: ast.expr,
        subjects: dict[tuple[_GeneralityScope, str], list[ast.expr]],
    ) -> None:
        self._associate_group((first, second))
        for literal, other in ((first, second), (second, first)):
            if not self._is_variant_node(literal) or self._is_variant_node(other):
                continue
            if enum := self._enum_type(scope, other):
                self._associate_string(literal, (enum,))
            if subject := _subject(other):
                subjects[scope, subject].append(literal)

    def _lookup_source(self, scope: _GeneralityScope, base: ast.expr) -> _GeneralityTarget:
        owner, source = scope.lookup(base.id) if isinstance(base, ast.Name) else (scope, base)
        if isinstance(source, ast.expr):
            source = self._display(source)
        match source:
            case ast.Call(func=ast.Attribute(attr=dict.values.__name__), args=[], keywords=[]):
                return None
            case ast.Name() | ast.Call() | ast.arg():
                return source
        return self.bindings.resolve(owner, source)

    def _lookup_sources(self, base: ast.expr) -> Iterator[_GeneralityTarget]:
        pending = [base]
        seen = set()
        while pending:
            part = pending.pop()
            if part in seen:
                continue
            seen.add(part)
            source = self._lookup_source(self.bindings.lexical[part], part)
            match source:
                case (ast.Name() as table) | ast.Call(
                    func=ast.Attribute(value=table, attr=dict.keys.__name__ | dict.items.__name__),
                    args=[], keywords=[],
                ):
                    pending.append(table)
                case ast.IfExp(body=left, orelse=right):
                    pending.extend((left, right))
                case _:
                    yield source

    def _selection(self, line: int, base: ast.expr, key: ast.expr | None) -> None:
        scope = self.bindings.lexical[base]
        for source in self._lookup_sources(base):
            if key is not None and self._associate_lookup(scope, source, key):
                continue
            if isinstance(source, ast.Dict):
                self._record_table(source)
            elif isinstance(source, (ast.arg, ast.Call)):
                self._unresolved_lookup(scope, line, source)

    def _unresolved_lookup(self, scope: _GeneralityScope, line: int, source: ast.arg | ast.Call) -> None:
        origin = scope.path
        if isinstance(source, ast.Call):
            owner = self.bindings.lexical[source]
            if _builtin_inputs(owner, source) is not None:
                return
            target = self.bindings.resolve(owner, source.func)
            if isinstance(target, _Function):
                origin = self.bindings.positions[target].path
        self.shapes.unresolved_lookup(scope.path, line, other_file=origin != scope.path)

    def _associate_lookup(
        self, scope: _GeneralityScope, source: _GeneralityTarget, key: ast.expr,
    ) -> bool:
        """Associate a table with its key type and report whether the key is fixed."""
        if _fixed_key(scope, key):
            return True
        member = self._member(key)
        enum = member.owner if member else self._enum_type(scope, key)
        if enum is not None and isinstance(source, ast.expr):
            self._associate_keys(self._candidate_nodes(source), enum)
        return member is not None

    def _associate_keys(self, nodes: tuple[ast.expr, ...], enum: ast.ClassDef) -> None:
        for node in nodes:
            self._associate_string(node, (enum,))

    def _table_members(self, nodes: tuple[ast.expr, ...]) -> Iterator[_EnumMember]:
        literals = set()
        members = set()
        for node in nodes:
            if member := self._associated_member(node):
                if VariantShapes.vocabulary((member.value,)):
                    members.add(member)
                    literals.add(member.token)
            elif value := _text_literal(node):
                literals.add(value)
        if len(literals) >= 2:
            yield from members

    def _associated_member(self, node: ast.expr) -> _EnumMember | None:
        if isinstance(node, ast.Constant):
            return self.associations.get(node)
        return self.refs.get(node)

    def _owned_enums(self) -> set[ast.ClassDef]:
        return {
            member.owner for nodes in self.tables.values()
            for member in self._table_members(nodes)
        }


class _EnumLiteralRewriter(ast.NodeTransformer):
    def __init__(self, analysis: _EnumAnalysis) -> None:
        self.analysis = analysis
        self.operands: set[ast.AST] = set()

    def _replacement(self, node: ast.AST, member: _EnumMember | None) -> ast.AST | None:
        if member is not None and member.owner in self.analysis.owned:
            value = member.token if VariantShapes.vocabulary((member.value,)) else member.value
            literal = ast.copy_location(ast.Constant(value=value), node)
            self.operands.add(literal)
            return literal
        return None

    @override
    def visit_Attribute(self, node: ast.Attribute) -> ast.AST:
        replacement = self._replacement(node, self.analysis.refs.get(node))
        return replacement if replacement is not None else self.generic_visit(node)

    @override
    def visit_Constant(self, node: ast.Constant) -> ast.AST:
        replacement = self._replacement(node, self.analysis.associations.get(node))
        return replacement if replacement is not None else node

    @override
    def visit_Compare(self, node: ast.Compare) -> ast.AST:
        self.generic_visit(node)
        left = node.left
        for index, right in enumerate(node.comparators):
            owned = left in self.operands or right in self.operands
            replacement = _IDENTITY_OPERATIONS.get(type(node.ops[index])) if owned else None
            if replacement is not None:
                node.ops[index] = replacement()
            left = right
        return node

    @override
    def visit_Call(self, node: ast.Call) -> ast.AST:
        display = self.analysis.proxies.get(node)
        if display is not None and display in self.analysis.tables:
            return self.generic_visit(display)
        return self.generic_visit(node)


def _case_values(node: ast.Match) -> Iterator[ast.expr]:
    for case in node.cases:
        for pattern in ast.walk(case.pattern):
            if isinstance(pattern, ast.MatchValue):
                yield pattern.value


def _text_literal(node: ast.AST | None) -> str | None:
    if (
        isinstance(node, ast.Constant)
        and isinstance(node.value, str)
        and VariantShapes.vocabulary((node.value,))
    ):
        return node.value
    return None


def _subject(node: ast.AST) -> str | None:
    if isinstance(node, (ast.Name, ast.Attribute, ast.Subscript)):
        return ast.dump(node)
    return None


def _string_keys(display: ast.Dict) -> list[str]:
    return [
        key.value for key in display.keys
        if isinstance(key, ast.Constant) and isinstance(key.value, str)
    ]


def _display_elements(node: ast.Tuple | ast.List | ast.Set) -> Iterator[ast.expr]:
    for element in node.elts:
        if isinstance(element, (ast.Tuple, ast.List, ast.Set)):
            yield from _display_elements(element)
        else:
            yield element


def _display_words(node: ast.Tuple | ast.List | ast.Set) -> list[str]:
    return [
        element.value for element in _display_elements(node)
        if isinstance(element, ast.Constant) and isinstance(element.value, str)
    ]


def _word_display(node: ast.AST | None, minimum: int) -> frozenset[str] | None:
    if not isinstance(node, (ast.Tuple, ast.List, ast.Set)):
        return None
    words = _display_words(node)
    if len(words) < minimum:
        return None
    return VariantShapes.vocabulary(words)


def _declared_dict_literals(node: ast.Dict) -> frozenset[str] | None:
    keys = _string_keys(node)
    return VariantShapes.vocabulary(keys) if len(keys) == len(node.keys) >= 2 else None


def _declared_literals(node: ast.AST | None) -> frozenset[str] | None:
    if isinstance(node, ast.Dict):
        return _declared_dict_literals(node)
    if (
        isinstance(node, ast.Call)
        and called_name(node) == _FROZENSET_NAME
        and len(node.args) == 1
        and not node.keywords
    ):
        return _word_display(node.args[0], 2)
    return _word_display(node, 2)


def _table_names(statement: ast.AST) -> list[str]:
    targets = (
        statement.targets
        if isinstance(statement, ast.Assign)
        else [statement.target]
        if isinstance(statement, ast.AnnAssign)
        else []
    )
    return [
        target.id for target in targets
        if isinstance(target, ast.Name) and target.id != EXPORT_LIST
    ]


type _DeclaredTable = tuple[str, ast.Assign | ast.AnnAssign, frozenset[str]]


def _declared_values(
    nodes: Iterable[ast.AST], mappings: AbstractSet[ast.expr],
) -> Iterator[tuple[str, ast.Assign | ast.AnnAssign, ast.expr]]:
    for statement in nodes:
        match statement:
            case ast.Assign(value=value) | ast.AnnAssign(value=ast.expr() as value):
                if isinstance(value, ast.Dict) and value not in mappings:
                    continue
                for name in _table_names(statement):
                    yield name, statement, value


def _declared_tables(
    tree: ast.Module, mappings: AbstractSet[ast.expr] = frozenset(),
) -> list[_DeclaredTable]:
    tables: dict[str, _DeclaredTable] = {}
    for name, statement, value in _declared_values(tree.body, mappings):
        literals = _declared_literals(value)
        if literals and len(literals) >= 2:
            tables[name] = (name, statement, literals)
    return list(tables.values())


def _fixed_key(scope: _GeneralityScope, key: ast.expr) -> bool:
    if isinstance(key, ast.Name):
        return isinstance(scope.lookup(key.id)[1], ast.Constant)
    return isinstance(key, ast.Slice) or literal_flags(key)[0]


def _selection_parts(
    node: ast.AST,
) -> tuple[ast.expr | None, ast.expr | None]:
    match node:
        case ast.Subscript(value=base, slice=key, ctx=ast.Load()):
            return base, key
        case ast.Call(func=ast.Attribute(value=base, attr=method), args=[key, *_]) if method in (
            DICT_GET, dict.__contains__.__name__,
        ):
            return base, key
    return None, None


def _add_literal(
    subjects: dict[str, set[str]],
    literal_node: ast.AST,
    subject_node: ast.AST,
) -> None:
    subject = _subject(subject_node)
    value = _text_literal(literal_node)
    if subject is not None and value is not None:
        subjects.setdefault(subject, set()).add(value)


def _display_sets(
    left: ast.AST,
    right: ast.AST,
    subjects: dict[str, set[str]],
    displays: list[frozenset[str]],
) -> bool:
    for display_side, other in ((right, left), (left, right)):
        literals = _word_display(display_side, 1)
        if literals is None:
            continue
        subject = _subject(other)
        if subject is not None:
            subjects.setdefault(subject, set()).update(literals)
        elif not literal_flags(other)[0]:
            displays.append(literals)
        return True
    return False


def _compare_literals(
    node: ast.Compare,
    subjects: dict[str, set[str]],
    displays: list[frozenset[str]],
) -> None:
    operands = [node.left, *node.comparators]
    for index, operation in enumerate(node.ops):
        left, right = operands[index], operands[index + 1]
        if isinstance(operation, (ast.In, ast.NotIn)) and _display_sets(
            left, right, subjects, displays
        ):
            continue
        if isinstance(operation, (ast.Eq, ast.NotEq, ast.In, ast.NotIn)):
            _add_literal(subjects, right, left)
            _add_literal(subjects, left, right)


def _or_pattern_literals(pattern: ast.AST) -> set[str]:
    if not isinstance(pattern, ast.MatchOr):
        return set()
    found: set[str] = set()
    for item in pattern.patterns:
        found.update(_pattern_literals(item))
    return found


def _pattern_literals(pattern: ast.AST) -> set[str]:
    if isinstance(pattern, ast.MatchValue):
        value = _text_literal(pattern.value)
        return set() if value is None else {value}
    if isinstance(pattern, ast.MatchAs):
        if pattern.pattern is None:
            return set()
        return _pattern_literals(pattern.pattern)
    return _or_pattern_literals(pattern)


def _match_into(
    node: ast.Match,
    _subjects: dict[str, set[str]],
    displays: list[frozenset[str]],
) -> None:
    literals: set[str] = set()
    for case in node.cases:
        literals.update(_pattern_literals(case.pattern))
    displays.append(frozenset(literals))


def _selection_into(
    display: ast.Dict, mappings: AbstractSet[ast.expr], displays: list[frozenset[str]],
) -> None:
    if display in mappings:
        displays.append(VariantShapes.vocabulary(_string_keys(display)))


def _scope_walk(
    nodes: Sequence[ast.AST], *, in_exception_context: bool = False,
) -> Iterator[tuple[ast.AST, bool]]:
    """Walk one function scope and mark nodes inside try or with blocks."""
    for node in nodes:
        if isinstance(
            node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)
        ):
            continue
        yield node, in_exception_context
        child_context = in_exception_context or isinstance(
            node, (ast.Try, ast.TryStar, ast.With, ast.AsyncWith)
        )
        yield from _scope_walk(list(ast.iter_child_nodes(node)), in_exception_context=child_context)


def _assertion_observations(scope: list[tuple[ast.AST, bool]]) -> set[ast.Compare]:
    """Find the assertion predicates eligible to be omitted as result observations."""
    observations: set[ast.Compare] = set()
    for node, in_exception_context in scope:
        match node:
            case ast.Assert() if in_exception_context:
                return set()
            case ast.Assert(test=ast.Compare(ops=[ast.Eq() | ast.NotEq()]) as test):
                observations.add(test)
    return observations


def _vocabulary_literals(
    subjects: dict[str, set[str]], displays: list[frozenset[str]]
) -> frozenset[str]:
    literals: set[str] = set()
    for values in [*subjects.values(), *displays]:
        if len(values) >= 2:
            literals.update(values)
    return frozenset(literals)


def _function_literals(
    node: ast.FunctionDef | ast.AsyncFunctionDef, mappings: AbstractSet[ast.expr] = frozenset(),
) -> frozenset[str]:
    subjects: dict[str, set[str]] = {}
    displays: list[frozenset[str]] = []
    scope = list(_scope_walk(node.body))
    observations = _assertion_observations(scope)
    for child, _ in scope:
        if child in observations:
            continue
        if isinstance(child, ast.Compare):
            _compare_literals(child, subjects, displays)
        elif isinstance(child, ast.Match):
            _match_into(child, subjects, displays)
        elif isinstance(child, ast.Dict):
            _selection_into(child, mappings, displays)
    return _vocabulary_literals(subjects, displays)


def _collect_owners(
    nodes: Sequence[ast.AST], prefix: str, relative: str,
    owners: list[Owner], mappings: AbstractSet[ast.expr],
) -> None:
    for node in nodes:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            name = function_identity(node, prefix)
            owners.append(Owner(
                relative,
                name,
                start_line(node),
                node.end_lineno or node.lineno,
                _function_literals(node, mappings),
            ))
            _collect_owners(node.body, f"{name}.", relative, owners, mappings)
            continue
        if isinstance(node, ast.ClassDef):
            _collect_owners(
                node.body, f"{prefix}{node.name}.", relative, owners, mappings
            )
            continue
        _collect_owners(
            list(ast.iter_child_nodes(node)), prefix, relative, owners, mappings
        )


def _python_owners(
    relative: str, tree: ast.Module, tables: list[_DeclaredTable], mappings: AbstractSet[ast.expr],
) -> list[Owner]:
    owners = [
        Owner(
            relative,
            name,
            statement.lineno,
            statement.end_lineno or statement.lineno,
            literals,
            table=True,
        )
        for name, statement, literals in tables
    ]
    _collect_owners(tree.body, "", relative, owners, mappings)
    return owners


def _module_functions(
    tree: ast.Module,
) -> dict[str, ast.FunctionDef | ast.AsyncFunctionDef]:
    return {
        node.name: node
        for node in tree.body
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
    }


def _format_literals(tables: list[_DeclaredTable]) -> frozenset[str]:
    return frozenset().union(*(values for _name, _statement, values in tables))


def _all_functions(tree: ast.Module) -> Iterator[_Function]:
    return (
        node for node in ast.walk(tree)
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
    )


def _module_call(
    node: ast.AST,
    functions: dict[str, ast.FunctionDef | ast.AsyncFunctionDef],
) -> tuple[_Function, ast.expr] | None:
    if not isinstance(node, ast.Call) or not isinstance(node.func, ast.Name):
        return None
    callee = functions.get(node.func.id)
    if callee is None or not node.args:
        return None
    return callee, node.args[0]


def _same_call(
    callee: ast.AST, argument: ast.AST, other: ast.AST, other_argument: ast.AST
) -> bool:
    return callee is not other and ast.dump(other_argument) == ast.dump(argument)


def _matching_calls(
    first: tuple[_Function, ast.expr] | None,
    second: tuple[_Function, ast.expr] | None,
) -> tuple[_Function, _Function, ast.expr] | None:
    if first is None or second is None:
        return None
    (callee, argument), (other, other_argument) = first, second
    if not _same_call(callee, argument, other, other_argument):
        return None
    return callee, other, argument


def _or_chain(
    node: ast.expr,
    functions: dict[str, ast.FunctionDef | ast.AsyncFunctionDef],
) -> list[tuple[_Function, _Function, ast.expr]]:
    if (
        not isinstance(node, ast.BoolOp)
        or not isinstance(node.op, ast.Or)
        or len(node.values) != 2
    ):
        return []
    pair = _matching_calls(
        _module_call(node.values[0], functions),
        _module_call(node.values[1], functions),
    )
    return [] if pair is None else [pair]


_SCOPE_NODES = (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)


type _AstField = ast.AST | Sequence[_AstField] | str | int | float | complex | bytes | None


def _statement_list(value: _AstField) -> list[ast.stmt] | None:
    match value:
        case list() as statements if statements and all(isinstance(item, ast.stmt) for item in statements):
            return statements
        case _:
            return None


def _child_blocks(value: _AstField) -> Iterator[list[ast.stmt]]:
    children: Sequence[_AstField] = value if isinstance(value, list) else (value,)
    for item in children:
        if isinstance(item, ast.AST):
            yield from _blocks(item)


def _blocks(node: ast.AST) -> Iterator[list[ast.stmt]]:
    """The statement lists of one function scope, without nested functions."""
    for _field, value in ast.iter_fields(node):
        statements = _statement_list(value)
        if statements is None:
            yield from _child_blocks(value)
            continue
        yield statements
        for statement in statements:
            if not isinstance(statement, _SCOPE_NODES):
                yield from _blocks(statement)


def _assigned_call(
    statement: ast.AST,
    functions: dict[str, ast.FunctionDef | ast.AsyncFunctionDef],
) -> tuple[str, tuple[_Function, ast.expr]] | None:
    if (
        isinstance(statement, ast.Assign)
        and len(statement.targets) == 1
        and isinstance(statement.targets[0], ast.Name)
    ):
        call = _module_call(statement.value, functions)
        if call is not None:
            return statement.targets[0].id, call
    return None


def _guard_name(test: ast.AST) -> str | None:
    match test:
        case ast.UnaryOp(op=ast.Not(), operand=ast.Name(id=name)):
            return name
        case ast.Compare(
            ops=[ast.Is()],
            left=ast.Name(id=name),
            comparators=[ast.Constant(value=None)],
        ):
            return name
    return None


def _guard_body(guard: ast.AST) -> ast.stmt | None:
    if not isinstance(guard, ast.If) or guard.orelse or len(guard.body) != 1:
        return None
    return guard.body[0]


def _returns_name(statement: ast.AST, name: str) -> bool:
    return (
        isinstance(statement, ast.Return)
        and isinstance(statement.value, ast.Name)
        and statement.value.id == name
    )


def _guard_assignment(
    block: list[ast.stmt],
    index: int,
    functions: dict[str, ast.FunctionDef | ast.AsyncFunctionDef],
) -> tuple[str, tuple[_Function, ast.expr]] | None:
    found = _assigned_call(block[index], functions)
    if found is None or index + 2 >= len(block):
        return None
    return found


def _guard_fallback(
    statement: ast.stmt,
    name: str,
    functions: dict[str, ast.FunctionDef | ast.AsyncFunctionDef],
) -> tuple[_Function, ast.expr] | None:
    found = _assigned_call(statement, functions)
    if found is None or found[0] != name:
        return None
    return found[1]


def _guard_chain(
    block: list[ast.stmt],
    index: int,
    functions: dict[str, ast.FunctionDef | ast.AsyncFunctionDef],
) -> list[tuple[_Function, _Function, ast.expr]]:
    found = _guard_assignment(block, index, functions)
    if found is None:
        return []
    name, first = found
    guard, final = block[index + 1], block[index + 2]
    if not isinstance(guard, ast.If):
        return []
    if (statement := _guard_body(guard)) is None:
        return []
    if (_guard_name(guard.test), _returns_name(final, name)) != (name, True):
        return []
    pair = _matching_calls(
        first, _guard_fallback(statement, name, functions)
    )
    return [] if pair is None else [pair]


def _single_return(
    body: list[ast.stmt],
    functions: dict[str, ast.FunctionDef | ast.AsyncFunctionDef],
) -> tuple[_Function, ast.expr] | None:
    if len(body) != 1:
        return None
    statement = body[0]
    if not isinstance(statement, ast.Return) or statement.value is None:
        return None
    return _module_call(statement.value, functions)


def _single_handler(statement: ast.AST) -> ast.ExceptHandler | None:
    if not isinstance(statement, (ast.Try, ast.TryStar)):
        return None
    if (
        len(statement.handlers) != 1
        or statement.orelse
        or statement.finalbody
    ):
        return None
    return statement.handlers[0]


def _try_chain(
    statement: ast.Try | ast.TryStar,
    functions: dict[str, ast.FunctionDef | ast.AsyncFunctionDef],
) -> list[tuple[_Function, _Function, ast.expr]]:
    handler = _single_handler(statement)
    if handler is None:
        return []
    pair = _matching_calls(
        _single_return(statement.body, functions),
        _single_return(handler.body, functions),
    )
    return [] if pair is None else [pair]


def _chains(
    block: list[ast.stmt],
    functions: dict[str, ast.FunctionDef | ast.AsyncFunctionDef],
) -> list[tuple[_Function, _Function, ast.expr]]:
    chains: list[tuple[_Function, _Function, ast.expr]] = []
    for index, statement in enumerate(block):
        if isinstance(statement, ast.Return) and statement.value is not None:
            chains.extend(_or_chain(statement.value, functions))
        chains.extend(_guard_chain(block, index, functions))
        if isinstance(statement, (ast.Try, ast.TryStar)):
            chains.extend(_try_chain(statement, functions))
    return chains


def _probes_one_format(first: _Function, second: _Function, formats: frozenset[str]) -> bool:
    """Tell whether two readers give the same type and differ in their names by a declared format."""
    return (
        first.returns is not None
        and second.returns is not None
        and ast.dump(first.returns) == ast.dump(second.returns)
        and bool((set(first.name.split("_")) ^ set(second.name.split("_"))) & formats)
    )


def _format_probes(
    node: _Function, functions: dict[str, ast.FunctionDef | ast.AsyncFunctionDef], formats: frozenset[str],
) -> Iterator[tuple[str, str, str]]:
    """Find each pair of readers that the function tries in turn on one argument, once per pair."""
    seen: set[tuple[str, str, str]] = set()
    for first, second, argument in itertools.chain.from_iterable(
        _chains(block, functions) for block in _blocks(node)
    ):
        names = sorted((first.name, second.name))
        key = names[0], names[1], ast.dump(argument)
        if key not in seen and _probes_one_format(first, second, formats):
            yield first.name, second.name, ast.unparse(argument)
        seen.add(key)


def _add_trials(relative: str, tree: ast.Module, formats: frozenset[str], shapes: VariantShapes) -> None:
    if formats:
        formats = frozenset(map(shapes.label, formats))
        functions = _module_functions(tree)
        for node in _all_functions(tree):
            span = Owner(
                relative, node.name, start_line(node), node.end_lineno or node.lineno, frozenset(),
            )
            for first, second, argument in _format_probes(node, functions, formats):
                shapes.add_trial(span, first, second, argument)


def _comparison_operands(node: ast.Compare) -> Iterator[ast.expr]:
    yield node.left
    yield from node.comparators
    for operator, right in zip(node.ops, node.comparators, strict=True):
        if isinstance(operator, (ast.In, ast.NotIn)) and isinstance(right, (ast.Tuple, ast.List, ast.Set)):
            yield from _display_elements(right)


def _literal_operands(
    node: ast.AST, mappings: AbstractSet[ast.expr],
) -> Iterator[ast.expr | None]:
    match node:
        case ast.Compare():
            yield from _comparison_operands(node)
        case ast.MatchValue(value=value):
            yield value
        case ast.Dict(keys=keys) if node in mappings:
            yield from keys
        case ast.MatchMapping(keys=keys):
            yield from keys


def _table_operands(tables: list[_DeclaredTable]) -> set[ast.AST]:
    """Find the literals inside each declared table that its own vocabulary names."""
    return {
        node for _name, statement, literals in tables
        for node in ast.walk(statement) if _text_literal(node) in literals
    }


def _external_operands(
    tree: ast.Module, owned: set[ast.AST], mappings: AbstractSet[ast.expr],
) -> Iterator[tuple[int, str]]:
    for node in ast.walk(tree):
        for operand in _literal_operands(node, mappings):
            literal = _text_literal(operand)
            if operand is not None and literal is not None and operand not in owned:
                yield operand.lineno, literal


def _python_table_readers(
    path: str, tree: ast.Module,
) -> Iterator[tuple[tuple[str, str], frozenset[tuple[str, ...]]]]:
    for name, function in _module_functions(tree).items():
        reads = frozenset(
            parts for node, _ in _scope_walk(function.body)
            if isinstance(node, (ast.Name, ast.Attribute)) and isinstance(node.ctx, ast.Load)
            and (parts := callee_parts(node))
        )
        yield (path, name), reads


def _read_source(root: Path, path: str) -> ast.Module:
    return read_python(path, root / path).tree


def _key_text(key: ast.expr) -> str:
    return str(key.value) if isinstance(key, ast.Constant) else ast.unparse(key)


def _display_items(display: ast.expr) -> Iterator[tuple[str, ast.expr]]:
    """Give each value of a mapping or a sequence under the text of its key or its position."""
    match display:
        case ast.Dict(keys=keys, values=values):
            for key, value in zip(keys, values, strict=True):
                if key is not None:
                    yield _key_text(key), value
        case ast.Tuple(elts=values) | ast.List(elts=values):
            for index, value in enumerate(values):
                yield str(index), value


def _constructor_fields(call: ast.Call, bindings: _GeneralityPython) -> Iterator[tuple[str, ast.expr]]:
    """Give each argument of a call that builds a record under its field name."""
    constructor = _shape_class_name(bindings, bindings.lexical[call], call.func)
    if isinstance(constructor, ast.ClassDef):
        names = (ast.unparse(item.target) for item in constructor.body if isinstance(item, ast.AnnAssign))
        yield from zip(names, call.args, strict=False)
    yield from ((keyword.arg, keyword.value) for keyword in call.keywords if keyword.arg)


def _row_callables(
    row: ast.expr, bindings: _GeneralityPython, fields: tuple[str, ...] = (),
) -> Iterator[tuple[str | None, tuple[str, ...]]]:
    """Name the callables that a table row holds, itself or in its fields."""
    match row:
        case ast.Call(args=[target, *_]) if called_name(row) == "partial":
            row = target
    if name := callee_parts(row):
        yield ".".join(fields) or None, name
        return
    items = _constructor_fields(row, bindings) if isinstance(row, ast.Call) else _display_items(row)
    for label, value in items:
        yield from _row_callables(value, bindings, (*fields, label))


def _lexical_name(scope: _GeneralityScope, name: tuple[str, ...]) -> tuple[str, ...]:
    """Qualify NAME by the function that binds it, which keeps equal local names apart."""
    source, binding = scope.lookup(name[0])
    if isinstance(binding, _GeneralityImport):
        return name
    return source.qualified(name[0]), *name[1:]


def _line_span(node: ast.stmt) -> tuple[int, int]:
    assert node.end_lineno is not None
    return node.lineno, node.end_lineno


def _python_variant_tables(
    path: str, tree: ast.Module, analysis: _EnumAnalysis,
) -> Iterator[VariantShapes.Table]:
    for name, statement, value in _declared_values(ast.walk(tree), analysis.tables.keys()):
        scope = analysis.bindings.lexical[statement]
        yield VariantShapes.Table(
            path, scope.qualified(name), *_line_span(statement),
            tuple(
                (field_name, key, _lexical_name(scope, target))
                for key, row in _display_items(value)
                for field_name, target in _row_callables(row, analysis.bindings)
            ),
        )


def _selection_origin(scope: _GeneralityScope, node: ast.expr) -> ast.expr:
    """Follow a local name to the earlier selection that supplies its value."""
    if isinstance(node, ast.Name):
        _, value = scope.lookup(node.id)
        if isinstance(value, (ast.Attribute, ast.Subscript, ast.Call)) and value.lineno < node.lineno:
            return value if callee_parts(value) or _selection_parts(value)[0] else node
    return node


def _called_entry(
    scope: _GeneralityScope, called: ast.expr,
) -> tuple[tuple[str, ...], str | None] | None:
    """Name the table and the row field that supply a called value."""
    fields: list[str] = []
    node = _selection_origin(scope, called)
    while True:
        match _selection_parts(node):
            case (ast.expr() as source, ast.expr() as key):
                if table := callee_parts(_selection_origin(scope, source)):
                    return _lexical_name(scope, table), ".".join(reversed(fields)) or None
                fields.append(_key_text(key))
            case _:
                if not isinstance(node, ast.Attribute):
                    return None
                source = node.value
                fields.append(node.attr)
        node = _selection_origin(scope, source)


def _python_variant_definitions(bindings: _GeneralityPython, shapes: VariantShapes) -> None:
    for definition, scope in bindings.positions.items():
        key = scope.path, scope.qualified(definition.name)
        shapes.definitions[key] = _line_span(definition)
        if isinstance(definition, ast.ClassDef) or isinstance(scope.owner, ast.ClassDef):
            shapes.class_definitions.add(key)


def _python_variant_references(bindings: _GeneralityPython, shapes: VariantShapes) -> None:
    for scope, expression in itertools.chain(bindings.value_references, bindings.expressions):
        if isinstance(expression, ast.Call):
            node, called = expression.func, True
            if entry := _called_entry(scope, node):
                shapes.lookups.add((scope.path, *entry))
        else:
            node, called = expression, False
        if name := callee_parts(node):
            shapes.references.append(VariantShapes.Reference(
                scope.path, node.lineno, _lexical_name(scope, name), scope.qualified("").removesuffix("."),
                called=called,
            ))


def measure_variant_shapes(
    _root: Path, paths: VariantShapes.Paths, _fixed: Mapping[str, frozenset[str]],
) -> VariantShapes:
    """Read dispatch owners, vocabulary uses, and trial parsing from Python."""
    shapes = VariantShapes()
    trees = {path: _read_source(paths.root, path) for path in paths}
    bindings = _lexical_bindings(paths, trees)
    analysis = _EnumAnalysis(bindings, _enum_definitions(bindings), trees, shapes)
    shapes.labels.update(analysis.labels)
    mappings = analysis.tables.keys()
    rewriter = _EnumLiteralRewriter(analysis)
    for path, tree in trees.items():
        for statement in tree.body:
            if _table_names(statement):
                rewriter.visit(statement)
        tables = _declared_tables(tree, mappings)
        _add_trials(path, tree, _format_literals(tables), shapes)
        rewriter.visit(tree)
        shapes.owners.extend(_python_owners(path, tree, tables, mappings))
        for line, literal in _external_operands(tree, _table_operands(tables), mappings):
            shapes.add_use(path, line, literal, ())
        shapes.readers.update(_python_table_readers(path, tree))
        shapes.tables.extend(_python_variant_tables(path, tree, analysis))
    _python_variant_definitions(bindings, shapes)
    _python_variant_references(bindings, shapes)
    return shapes

_OPEN_NAME = "open"
_FLAG_MODE_NAME = "flags"
_FILE_OPEN_SPECS: dict[str, tuple[str, int, str]] = {
    _OPEN_NAME: ("file", 1, "mode"),
    "builtins.open": ("file", 1, "mode"),
    "io.open": ("file", 1, "mode"),
    "os.open": ("path", 1, _FLAG_MODE_NAME),
}
_PATH_TYPES = frozenset({"pathlib.Path", "pathlib.PosixPath", "pathlib.WindowsPath", "Path"})
_FORMAT_SCHEMA_KEY = "schema"
_FORMAT_VERSION_KEY = "version"


def _surface_operand(call: ast.Call, position: int, name: str) -> ast.expr | None:
    for index, argument in enumerate(call.args):
        if isinstance(argument, ast.Starred):
            break
        if index == position:
            return argument
    for named_argument in call.keywords:
        if named_argument.arg == name:
            return named_argument.value
    return None


@dataclass(frozen=True)
class _Launch:
    """Hold the operands that name a launched program; without either, the call does not name one."""

    argv: ast.expr | None = None
    executable: ast.expr | None = None
    spread: tuple[ast.expr, ...] = ()
    search_path: bool = True

    def command(self) -> tuple[ast.expr, ...]:
        """Return the program and its arguments, with computed arguments as one starred expression."""
        listed = _listed_arguments(self)
        if self.executable is None:
            return listed
        computed = bool(listed) and isinstance(listed[0], ast.Starred)
        return (self.executable, *(listed if computed else listed[1:]))

    def program(self) -> ast.expr | None:
        """Return the expression spelling the program, or the command that holds it."""
        program = (
            self.argv.elts[0]
            if isinstance(self.argv, (ast.List, ast.Tuple)) and self.argv.elts
            else None
        )
        return self.executable or (self.argv if isinstance(program, ast.Starred) else program or self.argv)

    def line(self, call: ast.Call) -> int:
        """Return the line of a literal program, or that of CALL."""
        program = self.program()
        return program.lineno if isinstance(program, ast.Constant) else call.lineno

    def vector(self) -> tuple[str, ...] | None:
        """Return the literal arguments of a launch whose executable is not computed."""
        computed = self.executable is not None and _string_literal(self.executable) is None
        return None if computed else _literal_vector(self.argv)


def _listed_arguments(launch: _Launch) -> tuple[ast.expr, ...]:
    if launch.argv is None:
        return launch.spread
    if isinstance(launch.argv, (ast.List, ast.Tuple)):
        return tuple(launch.argv.elts)
    if launch.executable is None and not isinstance(launch.argv, ast.Name):
        return (launch.argv,)
    return (ast.Starred(launch.argv),)


def _subprocess_launch(call: ast.Call) -> _Launch:
    shell = _surface_operand(call, 8, "shell")
    if shell is not None and not (isinstance(shell, ast.Constant) and not shell.value):
        return _Launch()
    executable = _surface_operand(call, 2, "executable")
    if isinstance(executable, ast.Constant) and executable.value is None:
        executable = None
    return _Launch(_surface_operand(call, 0, "args"), executable)


def _process_launch(
    call: ast.Call, parameters: Signature, *, search_path: bool, env_last: bool = False,
) -> _Launch | None:
    """Read an os launch, or nothing from a call its signature refuses."""
    if _generality_unpacked(call):
        return _Launch()
    try:
        arguments = _call_arguments(call, parameters)
    except TypeError:
        return None
    argv = arguments.get("argv", arguments.get("args"))
    executable = arguments.get("file", arguments.get("path"))
    assert executable is None or isinstance(executable, ast.expr)
    if isinstance(argv, tuple):
        spread = argv[:-1] if env_last else argv
        return _Launch(executable=executable, spread=spread, search_path=search_path)
    return _Launch(argv, executable, search_path=search_path)


def _shell_text_launch(_call: ast.Call) -> _Launch:
    return _Launch()


def _spread_launch(call: ast.Call) -> _Launch:
    if not call.args:
        return _Launch(executable=_surface_operand(call, 0, "program"))
    return _Launch(spread=tuple(call.args))


type _LaunchReader = Callable[[ast.Call], _Launch | None]
_POSIX_SPAWN_SIGNATURE = signature(lambda path, argv, env, /, **options: None)
_PROGRAM_LAUNCHES: dict[str, _LaunchReader] = {
    **dict.fromkeys(SUBPROCESS_LAUNCHES, _subprocess_launch),
    **dict.fromkeys(("subprocess.getoutput", "subprocess.getstatusoutput"), _shell_text_launch),
    **{
        f"os.{name}": partial(
            _process_launch, parameters=signature(getattr(os, name)),
            search_path=name.endswith(("p", "pe")), env_last=name.endswith(("le", "lpe")),
        )
        for name in dir(os) if name.startswith(("exec", "spawn"))
    },
    "os.posix_spawn": partial(_process_launch, parameters=_POSIX_SPAWN_SIGNATURE, search_path=False),
    "os.posix_spawnp": partial(_process_launch, parameters=_POSIX_SPAWN_SIGNATURE, search_path=True),
}
_SCRIPT_LAUNCHES: dict[str, _LaunchReader] = {
    **_PROGRAM_LAUNCHES,
    **dict.fromkeys(("os.system", "os.popen", "asyncio.create_subprocess_shell"), _shell_text_launch),
    "asyncio.create_subprocess_exec": _spread_launch,
}


def _launch(call: ast.Call, target: str) -> _Launch | None:
    """Read the process launch CALL makes when TARGET starts a program."""
    reader = _PROGRAM_LAUNCHES.get(target)
    return None if reader is None else reader(call)


def _module_package(source: str) -> tuple[str, ...]:
    """Split the dotted name that a module has from the repository root."""
    module = PurePosixPath(source).with_suffix("")
    return (module.parent if module.name == "__init__" else module).parts


def _launch_word(word: ast.expr, *, names: dict[str, str]) -> str | None:
    if _surface_name(word, names) == "sys.executable":
        return SourceLanguage.PYTHON.value
    return _string_literal(word)


def _launch_bindings(
    source: str, bindings: _DynamicBindings, parents: dict[ast.AST, ast.AST],
) -> dict[int, dict[str, str]]:
    """Name what each scope of a module imports or binds, and its definitions as other modules import them."""
    scopes: dict[int, dict[str, str]] = defaultdict(dict)
    for node in bindings.imports:
        scopes[_scope_line(node, parents)].update(ScopedImports([node]).names)
    for name, lines in _assigned_loader_lines(bindings.table, set(_imported_heads(bindings.imports))).items():
        for line in lines:
            scopes[line][name] = ""
    for definition in bindings.tree.body:
        if isinstance(definition, _Function | ast.ClassDef):
            scopes[0][definition.name] = ".".join((*_module_package(source), definition.name))
    return scopes


def _module_constants(body: Iterable[ast.stmt]) -> dict[tuple[str, bool], list[ast.expr]]:
    """Expand scalar command words and starred sequences, never flatten a nested list."""
    constants: dict[tuple[str, bool], list[ast.expr]] = {}
    for statement in body:
        match statement:
            case ast.Assign(targets=[ast.Name(id=name)], value=ast.List(elts=words) | ast.Tuple(elts=words)):
                constants[name, True] = [
                    constants.get((_variable_word(word), False), [word])[0] for word in words
                ]
            case ast.Assign(targets=[ast.Name(id=name)], value=ast.Constant() as word):
                constants[name, False] = [word]
    return constants


class _LaunchModule:
    """Resolve the names that each node of one measured file sees."""

    def __init__(self, source: str, facts: _PythonSource) -> None:
        self.nodes = facts.bindings.nodes
        self.sole_imports = facts.sole_imports
        self.constants = _module_constants(facts.bindings.tree.body)
        self._source = source
        self._parents = _syntax_parents(self.nodes)
        self._scopes = _launch_bindings(source, facts.bindings, self._parents)
        self.callees = {node: self.callee(node) for node in self.nodes if isinstance(node, ast.Call)}

    def names(self, node: ast.AST) -> dict[str, str]:
        """Give what each name in the scopes around NODE stands for, innermost last."""
        names: dict[str, str] = {}
        for line in reversed(tuple(_visible_scopes(node, self._parents))):
            names.update(self._scopes.get(line, {}))
        return names

    def callee(self, call: ast.Call) -> str:
        """Name the imported or local function CALL calls from the import root, or nothing for another."""
        names = self.names(call)
        if (callee_parts(call.func) or ("",))[0] not in names:
            return ""
        name = _surface_name(call.func, names)
        member = name.lstrip(".")
        level = len(name) - len(member)
        package = PurePosixPath(self._source).parts[:-level] if level else ()
        return ".".join((*package, member.removeprefix("None.")))

    def function_around(self, node: ast.AST) -> tuple[str, _Function] | None:
        """Find the function that runs NODE, with its name from the top of the file."""
        function = _import_scope(node, self._parents)
        if not isinstance(function, _Function):
            return None
        members, owner = [function.name], _import_scope(function, self._parents)
        while isinstance(owner, _Function | ast.ClassDef):
            members.append(owner.name)
            owner = _import_scope(owner, self._parents)
        return ".".join(reversed(members)), function


def _variable_word(word: ast.expr) -> str:
    """Name the variable that supplies WORD as itself, as text or as a spread, or nothing."""
    match word:
        case ast.Name(id=name) | ast.Starred(value=ast.Name(id=name)):
            return name
        case ast.Call(func=ast.Name(id=str.__name__), args=[ast.Name(id=name)], keywords=[]):
            return name
    return ""


def _filled_words(word: ast.expr, value: ast.expr | None) -> Iterator[ast.expr]:
    """Put the argument VALUE in place of WORD; a computed spread holds only options."""
    if not isinstance(word, ast.Starred):
        yield value or word
    elif isinstance(value, (ast.List, ast.Tuple)):
        yield from (item for item in value.elts if not isinstance(item, ast.Starred))


@dataclass(frozen=True)
class _HelperCommand:
    """Hold a command that a measured function spells from its parameters, to launch or to return."""

    words: tuple[ast.expr, ...]
    positions: Mapping[str, int]
    search_path: bool
    returned: bool

    def read(self, call: ast.Call) -> _Launch:
        """Read the command that the function spells for CALL, which may supply all of it."""
        supplied = []
        for word in self.words:
            name = _variable_word(word)
            position = self.positions.get(name)
            supplied.append((word, None if position is None else _surface_operand(call, position, name)))
        match supplied:
            case [(ast.Starred(), command)]:
                return _Launch(command, search_path=self.search_path)
        filled = [item for word, value in supplied for item in _filled_words(word, value)]
        return _Launch(ast.List(filled), search_path=self.search_path)

    def supplied(self, call: ast.Call, operand: ast.expr | None, sole_imports: Mapping[str, str]) -> bool:
        """Tell an operand that CALL supplies from one the function fixes; a returned one must name a file."""
        if self.returned:
            return not isinstance(self.words[0], ast.Name) and bool(_sibling_name(operand, sole_imports))
        return operand is None or len(self.words) == 1 or operand in ast.walk(call)


def _known_launch(launcher: str, call: ast.Call) -> _Launch | None:
    """Read the launch CALL makes when LAUNCHER is a standard library function."""
    reader = _SCRIPT_LAUNCHES.get(launcher)
    return None if reader is None else reader(call)


def _own_commands(module: _LaunchModule) -> Iterator[tuple[ast.AST, Sequence[ast.expr], bool]]:
    """List the words that MODULE launches directly or returns, and whether the path finds the program."""
    for node in module.nodes:
        match node:
            case ast.Call() if (found := _known_launch(module.callees[node], node)) is not None:
                yield node, found.command(), found.search_path
            case ast.Return(value=ast.List(elts=words) | ast.Tuple(elts=words)):
                yield node, words, True


def _spelled_words(
    module: _LaunchModule, node: ast.AST, words: Iterable[ast.expr], bound: Collection[str],
) -> Iterator[ast.expr]:
    """Put a constant of the file or the interpreter in place of each word of NODE that it fixes."""
    names = module.names(node)
    for word in words:
        name = _variable_word(word)
        key = (name, isinstance(word, ast.Starred))
        for item in [word] if name in bound else module.constants.get(key, [word]):
            literal = _launch_word(item, names=names)
            yield item if literal is None else ast.Constant(literal)


def _bound_names(function: _Function) -> tuple[dict[str, int], set[str]]:
    """Give the position of each parameter that FUNCTION never rebinds, and every name it binds."""
    rebound = {
        node.id for node in ast.walk(function)
        if isinstance(node, ast.Name) and not isinstance(node.ctx, ast.Load)
    }
    parameters = function.args
    listed = [item.arg for item in (*parameters.posonlyargs, *parameters.args, *parameters.kwonlyargs)]
    positions = dict(zip(listed, itertools.count()))
    for name in rebound:
        positions.pop(name, None)
    return positions, rebound.union(listed)


def _spelled_commands(module: _LaunchModule) -> Iterator[tuple[str, _HelperCommand]]:
    """Name each function that spells a command from its parameters, with that command."""
    for node, words, search_path in _own_commands(module):
        if (found := module.function_around(node)) is None:
            continue
        name, function = found
        positions, bound = _bound_names(function)
        fixed = tuple(_spelled_words(module, node, words, bound))
        if not positions.keys().isdisjoint(map(_variable_word, fixed)):
            yield name, _HelperCommand(fixed, positions, search_path, returned=isinstance(node, ast.Return))


class _ProjectLaunches:
    """Read process launches, also through the measured functions that spell their commands."""

    def __init__(
        self, sources: Mapping[str, _PythonSource], identities: Mapping[str, Iterable[str]],
        contracts: ContractLookup,
    ) -> None:
        self._contracts = contracts
        self._modules = {source: _LaunchModule(source, facts) for source, facts in sources.items()}
        self._helpers: dict[str, list[_HelperCommand]] = defaultdict(list)
        for source, module in self._modules.items():
            providers = {".".join(_module_package(source)), *identities.get(source, ())}
            for name, command in _spelled_commands(module):
                for provider in providers:
                    self._helpers[f"{provider}.{name}"].append(command)

    def _call_entries(self, module: _LaunchModule, call: ast.Call) -> Iterator[_LaunchedEntry]:
        launcher = module.callees[call]
        if (known := _known_launch(launcher, call)) is not None:
            yield from self._read(module, call, known)
        for command in self._helpers.get(launcher, ()):
            for found in self._read(module, call, command.read(call)):
                if command.supplied(call, found.operand, module.sole_imports):
                    yield found

    def _read(self, module: _LaunchModule, call: ast.Call, launch: _Launch) -> Iterator[_LaunchedEntry]:
        """Name the entries of a launch, with None for a command the source does not list."""
        if isinstance(launch.argv, ast.Call) and any(self._call_entries(module, launch.argv)):
            return
        launcher, command = module.callees[call], launch.command()
        if not command or isinstance(command[0], ast.Starred):
            yield _LaunchedEntry(launcher, call.lineno, Entry.SCRIPT, None, None)
            return
        words = Words[ast.expr](
            literal=partial(_launch_word, names=module.names(call)),
            spread=lambda word: isinstance(word, ast.Starred), inline=ast.Constant,
        )
        language, entries = command_entries(
            command, words, search_path=launch.search_path, contracts=self._contracts,
        )
        for entry, operand in entries:
            yield _LaunchedEntry(launcher, call.lineno, entry, operand, language)

    def entries(self, source: str) -> Iterator[_LaunchedEntry]:
        """List the entries that the process launches of one file run."""
        module = self._modules[source]
        for call in module.callees:
            yield from self._call_entries(module, call)


class Launches:
    """Read process commands in one module and the entries launched across a project."""

    def __init__(self, tree: ast.Module, bindings: Mapping[str, int]) -> None:
        self.constants = {
            key: words for key, words in _module_constants(tree.body).items() if bindings[key[0]] == 1
        }

    def command(self, call: ast.Call, target: str) -> Iterator[str | None]:
        """Expand a command from unique module bindings, keeping unresolved arguments in place."""
        launch = _known_launch(target, call)
        if launch is not None:
            for word in launch.command():
                key = _variable_word(word), isinstance(word, ast.Starred)
                yield from map(_string_literal, self.constants.get(key, [word]))

    @staticmethod
    def entries(
        root: Path, paths: list[str], contracts: ContractLookup,
    ) -> list[Launch]:
        """Read the entries of each process launch, with None where the source does not spell one."""
        sources = {path: _extract_python(root, path) for path in paths}
        project = _ProjectLaunches(sources, {}, contracts)
        launches = []
        for path, facts in sources.items():
            for found in project.entries(path):
                if found.entry == Entry.SCRIPT:
                    value = _path_operand(found.operand, facts.sole_imports)[0]
                else:
                    value = _string_literal(found.operand)
                launches.append(Launch(
                    path, found.line, found.entry, value, language=found.language,
                ))
        return launches


def _literal_vector(operand: ast.expr | None) -> tuple[str, ...] | None:
    if not isinstance(operand, (ast.List, ast.Tuple)) or not operand.elts:
        return None
    vector: list[str] = []
    for element in operand.elts:
        value = _string_literal(element)
        if value is None:
            return None
        vector.append(value)
    return tuple(vector)


def _surface_name(node: ast.expr, imports: dict[str, str]) -> str:
    parts = callee_parts(node)
    if not parts:
        return ""
    first, *rest = parts
    return ".".join((imports.get(first, first), *rest))


def _last_path_literal(
    parts: Sequence[ast.expr], resolve: Callable[[ast.expr], ast.Constant | None],
) -> ast.Constant | None:
    for part in reversed(parts):
        if (literal := resolve(part)) is not None:
            return literal
    return None


class _PathReader[PathValue, Row](AstWalker):
    def __init__(self, path: str, tree: ast.Module, unknown: PathValue) -> None:
        self.path = path
        self.data = DataScope(tree)
        self.rows: list[Row] = []
        self.imports: dict[str, str] = {}
        self.paths: dict[str, PathValue] = {}
        self.unknown = unknown

    def scan(self, body: list[ast.stmt], shadowed: dict[str, str]) -> None:
        previous = self.imports, self.paths
        self.imports = self.imports | shadowed | ScopedImports(body).names
        self.paths = self.paths | dict.fromkeys(shadowed, self.unknown)
        for statement in body:
            self.walk(statement)
        self.imports, self.paths = previous

    def _function_def(self, node: _Function) -> None:
        self._header(node)
        args = node.args
        parameters = [*args.posonlyargs, *args.args, *args.kwonlyargs]
        parameters.extend(filter(None, (args.vararg, args.kwarg)))
        self.scan(node.body, dict.fromkeys((arg.arg for arg in parameters), ""))

    def _class_def(self, node: ast.ClassDef) -> None:
        self._header(node)
        self.scan(node.body, {})

    def _header(self, node: _Function | ast.ClassDef) -> None:
        body = set(node.body)
        for child in filterfalse(body.__contains__, ast.iter_child_nodes(node)):
            self.walk(child)

    @override
    def walk(self, node: ast.AST) -> None:
        enclosing = self.data
        self.data = enclosing.nested(node)
        super().walk(node)
        self.data = enclosing


class _SurfaceReader(_PathReader[ast.Constant | None, Surface]):
    def __init__(self, path: str, tree: ast.Module) -> None:
        super().__init__(path, tree, None)

    def _append(self, role: str, node: ast.expr | None) -> None:
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            self.rows.append(Surface(self.path, node.lineno, role, node.value))

    def _path_literal(self, node: ast.expr | None) -> ast.Constant | None:
        match node:
            case ast.Constant(value=str()):
                return node
            case ast.Name(id=name):
                return self.paths.get(name)
            case ast.BinOp(left=left, op=ast.Div(), right=right):
                return _last_path_literal((left, right), self._path_literal)
            case ast.Call(func=func, args=args) if _surface_name(func, self.imports) in _PATH_TYPES:
                return _last_path_literal(args, self._path_literal)
        return None

    def _assign(self, node: ast.Assign | ast.AnnAssign) -> None:
        self._walk_children(node)
        targets = node.targets if isinstance(node, ast.Assign) else [node.target]
        for target in targets:
            if isinstance(target, ast.Name):
                self.paths[target.id] = self._path_literal(node.value)

    def _call(self, node: ast.Call) -> None:
        target = _surface_name(node.func, self.imports)
        if (launch := _launch(node, target)) is not None:
            self.rows.extend(
                Surface(self.path, launch.line(node), Surface.COMMAND, program, launch.vector())
                for program in self.data.programs(launch.program())
            )
        operand = _file_operand(node, target, None)
        self._append(Surface.STATE_PATH, self._path_literal(operand))
        self._walk_children(node)

    def _dictionary(self, node: ast.Dict) -> None:
        for key, value in zip(node.keys, node.values, strict=True):
            if _string_literal(key) in (_FORMAT_SCHEMA_KEY, _FORMAT_VERSION_KEY):
                self._append(Surface.DATA_FORMAT, value)
        self._walk_children(node)

    _handlers: ClassVar[NodeHandlers] = syntax_handlers(
        _PathReader._function_def, _PathReader._class_def, _assign, _call,
    ) | {ast.Dict: _dictionary}


def measure_surfaces(root: Path, paths: list[str]) -> list[Surface]:
    """Find the programs of process launches, paths used for file I/O, and dict format values."""
    rows: list[Surface] = []
    for path in paths:
        tree = _read_source(root, path)
        reader = _SurfaceReader(path, tree)
        reader.scan(tree.body, {})
        rows.extend(reader.rows)
    return rows


_JOIN_FUNCTIONS = frozenset({"os.path.join", "posixpath.join"})
_PASSTHROUGH_PATH_METHODS = frozenset({"resolve", "absolute", "expanduser"})
_PASSTHROUGH_PATH_FUNCTIONS = frozenset({"str", "os.fspath", "os.path.normpath", "posixpath.normpath"})
_WRITE_MODE_CHARS = frozenset("wax")
_WRITE_OS_FLAGS = frozenset({"O_WRONLY", "O_CREAT", "O_TRUNC"})
_READ_OS_FLAGS = frozenset({"O_RDONLY", "O_RDWR"})
_MAX_PATTERN_COMBINATIONS = 32
_BINARY_COMBINERS: Mapping[type[ast.operator], Callable[[FilePattern, FilePattern], FilePattern]] = {
    ast.Div: FilePattern.join,
    ast.Add: FilePattern.concat,
}


def _combine_patterns(
    left: tuple[FilePattern, ...],
    right: tuple[FilePattern, ...],
    combine: Callable[[FilePattern, FilePattern], FilePattern],
) -> tuple[FilePattern, ...]:
    merged = tuple(dict.fromkeys(combine(first, second) for first in left for second in right))
    return merged if len(merged) <= _MAX_PATTERN_COMBINATIONS else (FilePattern.unknown(),)


def _fold_patterns(
    groups: Sequence[tuple[FilePattern, ...]],
    combine: Callable[[FilePattern, FilePattern], FilePattern],
) -> tuple[FilePattern, ...]:
    if not groups:
        return (FilePattern.unknown(),)
    current = groups[0]
    for group in groups[1:]:
        current = _combine_patterns(current, group, combine)
    return current


def _is_read_mode(mode_node: ast.expr | None, scope: DataScope) -> bool:
    if mode_node is None:
        return True
    modes = scope.strings(mode_node)
    return all(
        isinstance(mode, str) and "r" in mode and _WRITE_MODE_CHARS.isdisjoint(mode)
        for mode in modes or {None}
    )


def _is_os_read(flags_node: ast.expr | None) -> bool:
    if flags_node is None:
        return False
    names = {
        "O_RDONLY" if (token := part.strip().rpartition(".")[2]) == "0" else token
        for part in ast.unparse(flags_node).split("|")
    }
    return _WRITE_OS_FLAGS.isdisjoint(names) and not _READ_OS_FLAGS.isdisjoint(names)


_JOIN_CALLS = _PATH_TYPES | _JOIN_FUNCTIONS


def _never(_call: ast.Call, _scope: DataScope | None) -> bool:
    return False


def _known_strings(values: frozenset[str | None]) -> list[str]:
    return sorted(value for value in values if value is not None)


def _parent_spec(node: ast.expr) -> tuple[ast.expr, int] | None:
    match node:
        case ast.Attribute(value=base, attr="parent"):
            return base, 1
        case ast.Subscript(
            value=ast.Attribute(value=base, attr="parents"),
            slice=ast.Constant(value=int() as index),
        ) if type(index) is int and index >= 0:
            return base, index + 1
    return None


def _string_patterns(node: ast.expr, scope: DataScope) -> tuple[FilePattern, ...]:
    values = scope.strings(node)
    literals = tuple(FilePattern.literal(value) for value in _known_strings(values))
    if not values or None in values:
        return (*literals, FilePattern.unknown())
    return literals


_MODE_CHECKS: Mapping[str, Callable[[ast.expr | None, DataScope], bool]] = {
    "mode": _is_read_mode,
    _FLAG_MODE_NAME: lambda node, _scope: _is_os_read(node),
}
_PATH_METHOD_CHECKS: Mapping[str, Callable[[ast.Call, DataScope | None], bool]] = {
    **dict.fromkeys(("read_text", "read_bytes"), lambda _call, _scope: True),
    **dict.fromkeys(("write_text", "write_bytes"), lambda _call, scope: scope is None),
    _OPEN_NAME: lambda call, scope: (
        scope is None or _is_read_mode(_surface_operand(call, 0, "mode"), scope)
    ),
}


def _format_operands(template: str, call: ast.Call) -> Iterator[ast.expr | None]:
    automatic = itertools.count()
    for literal, field_name, spec, conversion in Formatter().parse(template):
        yield ast.Constant(literal)
        if field_name is not None:
            key = field_name or str(next(automatic))
            index = int(key) if key.isdecimal() else -1
            operand = _surface_operand(call, index, key)
            yield operand if (spec, conversion) == ("", None) else None


def _file_operand(call: ast.Call, target: str, scope: DataScope | None) -> ast.expr | None:
    """Find the file operand of an I/O call, restricting it to reads when a scope is supplied."""
    if (spec := _FILE_OPEN_SPECS.get(target)) is not None:
        path_name, mode_index, mode_name = spec
        if scope is None or _MODE_CHECKS[mode_name](_surface_operand(call, mode_index, mode_name), scope):
            return _surface_operand(call, 0, path_name)
    elif isinstance(call.func, ast.Attribute):
        if _PATH_METHOD_CHECKS.get(call.func.attr, _never)(call, scope):
            return call.func.value
    return None


def _read_parameters(
    module: _LaunchModule, scope: DataScope,
) -> Iterator[tuple[str, str, int]]:
    for call, callee in module.callees.items():
        if (owner := module.function_around(call)) is None:
            continue
        name, function = owner
        operand = _file_operand(call, callee or _surface_name(call.func, {}), scope.nested(function))
        if operand is None:
            continue
        parameter = _variable_word(operand)
        if (position := _bound_names(function)[0].get(parameter)) is not None:
            yield name, parameter, position


type _ReadParameters = dict[str, set[tuple[str, int]]]


class _FileReadReader(_PathReader[tuple[FilePattern, ...], FileRead]):
    def __init__(self, path: str, source: _PythonSource, helpers: _ReadParameters) -> None:
        self.tree = source.bindings.tree
        super().__init__(path, self.tree, (FilePattern.unknown(),))
        module = _LaunchModule(path, source)
        self.callees = module.callees
        self.helpers = helpers
        for name, parameter, position in _read_parameters(module, self.data):
            helpers[".".join((*_module_package(path), name))].add((parameter, position))

    def _record(self, node: ast.expr | None, line: int) -> None:
        if node is None:
            return
        for pattern in self._patterns(node):
            self.rows.append(pattern.at(self.path, line))

    def _ancestors(self, base: ast.expr, depth: int) -> tuple[FilePattern, ...]:
        patterns = self._patterns(base)
        for _ in range(depth):
            parents = tuple(dict.fromkeys(pattern.parent() for pattern in patterns))
            if parents == patterns:
                break
            patterns = parents
        return patterns

    def _patterns(self, node: ast.expr | None) -> tuple[FilePattern, ...]:
        match node:
            case None:
                return self.unknown
            case ast.Constant(value=str() as text):
                return (FilePattern.literal(text),)
            case ast.Name(id="__file__"):
                return (FilePattern.literal(self.path),)
            case ast.Name(id=name):
                return self.paths.get(name) or _string_patterns(node, self.data)
            case _:
                return self._expr_patterns(node)

    def _joined_patterns(self, parts: Iterable[ast.expr | None]) -> tuple[FilePattern, ...]:
        groups = []
        for part in parts:
            if isinstance(part, ast.FormattedValue):
                part = part.value if (part.conversion, part.format_spec) == (-1, None) else None
            groups.append(self._patterns(part))
        return _fold_patterns(groups, FilePattern.concat)

    def _expr_patterns(self, node: ast.expr) -> tuple[FilePattern, ...]:
        if isinstance(node, ast.JoinedStr):
            return self._joined_patterns(node.values)
        if isinstance(node, ast.BinOp) and (combine := _BINARY_COMBINERS.get(type(node.op))) is not None:
            return _combine_patterns(self._patterns(node.left), self._patterns(node.right), combine)
        if (parent := _parent_spec(node)) is not None:
            return self._ancestors(*parent)
        if isinstance(node, ast.Call):
            return self._call_patterns(node)
        return _string_patterns(node, self.data)

    def _call_patterns(self, node: ast.Call) -> tuple[FilePattern, ...]:
        target = _surface_name(node.func, self.imports)
        if target in _JOIN_CALLS:
            return _fold_patterns(list(map(self._patterns, node.args)), FilePattern.join)
        if target in _PASSTHROUGH_PATH_FUNCTIONS:
            return self._patterns(_surface_operand(node, 0, "path"))
        if isinstance(node.func, ast.Attribute):
            if handler := _PATH_METHOD_PATTERNS.get(node.func.attr):
                return handler(self, node.func.value, node)
        return _string_patterns(node, self.data)

    def _passthrough_method(self, receiver: ast.expr, _call: ast.Call) -> tuple[FilePattern, ...]:
        return self._patterns(receiver)

    def _joinpath_method(self, receiver: ast.expr, call: ast.Call) -> tuple[FilePattern, ...]:
        return _fold_patterns([self._patterns(receiver), *map(self._patterns, call.args)], FilePattern.join)

    def _with_name_method(self, receiver: ast.expr, call: ast.Call) -> tuple[FilePattern, ...]:
        if len(call.args) != 1:
            return self.unknown
        return _combine_patterns(self._ancestors(receiver, 1), self._patterns(call.args[0]), FilePattern.join)

    def _format_method(self, receiver: ast.expr, call: ast.Call) -> tuple[FilePattern, ...]:
        template = _string_literal(receiver)
        if template is None:
            return self.unknown
        return self._joined_patterns(_format_operands(template, call))

    def _glob_method(
        self, receiver: ast.expr, call: ast.Call, *, recursive: bool,
    ) -> tuple[FilePattern, ...]:
        if len(call.args) != 1:
            return self.unknown
        prefix = "**/" if recursive else ""
        globs = tuple(FilePattern(prefix + name) for name in _known_strings(self.data.strings(call.args[0])))
        return _combine_patterns(self._patterns(receiver), globs or self.unknown, FilePattern.join)

    def _iterdir_method(self, receiver: ast.expr, call: ast.Call) -> tuple[FilePattern, ...]:
        if call.args:
            return self.unknown
        return _combine_patterns(self._patterns(receiver), self.unknown, FilePattern.join)

    def _assign(self, node: ast.Assign | ast.AnnAssign | ast.NamedExpr) -> None:
        self._walk_children(node)
        if node.value is not None:
            patterns = self._patterns(node.value)
            for target in node.targets if isinstance(node, ast.Assign) else [node.target]:
                if isinstance(target, ast.Name):
                    self.paths[target.id] = patterns

    def _for(self, node: ast.For | ast.AsyncFor) -> None:
        self.walk(node.iter)
        match node.target, node.iter:
            case ast.Name(id=name), ast.Call(func=ast.Attribute(attr=method)) as call:
                if method in _PATH_ITERATORS:
                    self.paths[name] = self._call_patterns(call)
        for statement in (*node.body, *node.orelse):
            self.walk(statement)

    def _call(self, node: ast.Call) -> None:
        callee = self.callees[node]
        target = callee or _surface_name(node.func, self.imports)
        self._record(_file_operand(node, target, self.data), node.lineno)
        for parameter, position in self.helpers.get(callee, ()):
            self._record(_surface_operand(node, position, parameter), node.lineno)
        self._walk_children(node)

    _handlers: ClassVar[NodeHandlers] = syntax_handlers(
        _PathReader._function_def, _PathReader._class_def, _assign, _call,
    ) | {
        ast.NamedExpr: _assign,
        ast.For: _for,
        ast.AsyncFor: _for,
    }


type _PathMethod = Callable[[_FileReadReader, ast.expr, ast.Call], tuple[FilePattern, ...]]
_PATH_ITERATORS: Mapping[str, _PathMethod] = {
    "glob": partial(_FileReadReader._glob_method, recursive=False),
    "rglob": partial(_FileReadReader._glob_method, recursive=True),
    "iterdir": _FileReadReader._iterdir_method,
}
_PATH_METHOD_PATTERNS: Mapping[str, _PathMethod] = {
    **dict.fromkeys(_PASSTHROUGH_PATH_METHODS, _FileReadReader._passthrough_method),
    "joinpath": _FileReadReader._joinpath_method,
    "with_name": _FileReadReader._with_name_method,
    "format": _FileReadReader._format_method,
    **_PATH_ITERATORS,
}


def measure_file_reads(root: Path, paths: list[str]) -> list[FileRead]:
    """Find file-read calls and the path patterns they can reach in Python sources."""
    helpers: _ReadParameters = defaultdict(set)
    readers = [_FileReadReader(path, _extract_python(root, path), helpers) for path in paths]
    for reader in readers:
        reader.scan(reader.tree.body, {})
    return [row for reader in readers for row in reader.rows]


_SKIPPED_TOKENS = frozenset({
    tokenize.ENCODING, tokenize.NEWLINE, tokenize.NL, tokenize.INDENT,
    tokenize.DEDENT, tokenize.COMMENT, tokenize.ENDMARKER,
})
_STRING_TOKENS = frozenset({tokenize.STRING, tokenize.FSTRING_START})
_DATA_TOKENS = frozenset({tokenize.FSTRING_MIDDLE, tokenize.FSTRING_END})
_TOKEN_TEXTS = {
    tokenize.NUMBER: "N",
    **dict.fromkeys(_STRING_TOKENS, "S"),
}


@dataclass(frozen=True)
class _PythonFunction:
    """Keep the AST and source coordinates needed to compare definitions and calls across revisions."""
    identity: str
    path: str
    name: str
    node: ast.FunctionDef | ast.AsyncFunctionDef
    start_line: int
    end_line: int
    final_name: str
    module_tables: dict[str, int] = field(compare=False, repr=False)
    is_method: bool = False
    has_external_base: bool = False
    namespace: str = SourceLanguage.PYTHON.call_namespace
    binding_scope: str | None = ""

    @cached_property
    def tables(self) -> dict[str, int]:
        """Share the definition's decision bindings across statement and total measurements."""
        return function_tables(self.node, self.module_tables)

    @cached_property
    def cc(self) -> int:
        """Score the executable body only when the comparison needs this definition."""
        return cyclomatic_complexity(ast.Module(body=self.node.body, type_ignores=[]), self.tables)

    @property
    def signature_line(self) -> int:
        """Locate the declaration itself when decorators precede the first measured line."""
        return self.node.lineno

    @property
    def protocol_method(self) -> bool:
        """Recognize data-model methods and methods reachable through an external base."""
        name = self.final_name
        return self.has_external_base or (
            self.is_method and len(name) > 4 and name.startswith("__") and name.endswith("__")
        )

    @property
    def definition(self) -> str:
        """Return an AST representation suitable for comparing callable definitions."""
        return ast.dump(self.node)

    @property
    def wrapper(self) -> Wrapper | None:
        """Recognize argument forwarding from a body with a single relevant expression."""
        return _wrapper(self.node)

    @property
    def tokens(self) -> tuple[str, ...]:
        """Return normalized body tokens for duplicate-fragment detection."""
        return _normalised_tokens(self.node)

    @cached_property
    def decision_statements(self) -> tuple[tuple[str, ...], ...]:
        """Preserve multiplicity when only one of several equivalent decisions moves."""
        return tuple(
            _normalised_tokens(statement)
            for statement in ast.walk(ast.Module(body=self.node.body, type_ignores=[]))
            if isinstance(statement, ast.stmt) and cyclomatic_complexity(statement, self.tables) > 1
        )


@dataclass(frozen=True)
class _DefinitionScope:
    prefix: str = ""
    in_class: bool = False
    file_scope: bool = True


def _collect_definitions(
    nodes: Iterable[ast.AST], scope: _DefinitionScope, overloads: tuple[set[str], set[str]],
) -> Iterator[tuple[_Function, _DefinitionScope]]:
    for node in nodes:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            if is_overload(node, *overloads):
                continue
            yield node, scope
            body = _DefinitionScope(f"{function_identity(node, scope.prefix)}.", file_scope=False)
            yield from _collect_definitions(node.body, body, overloads)
        elif isinstance(node, ast.ClassDef):
            body = _DefinitionScope(
                f"{scope.prefix}{node.name}.", in_class=True, file_scope=scope.file_scope,
            )
            yield from _collect_definitions(node.body, body, overloads)
        else:
            yield from _collect_definitions(ast.iter_child_nodes(node), scope, overloads)


def _dotted(node: ast.AST) -> str | None:
    """The dotted spelling of a called name, so a wrapper names its callee."""
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        base = _dotted(node.value)
        return f"{base}.{node.attr}" if base else node.attr
    return None


def _shape_children(
    node: ast.AST, caller: str | None, enclosing: tuple[str, ...], identities: dict[int, str],
) -> Iterator[tuple[ast.AST, str | None, tuple[str, ...]]]:
    body: set[ast.stmt] | tuple[()] = ()
    inner = enclosing
    if isinstance(node, _Function) and id(node) in identities:
        caller = identities[id(node)]
        body = set(node.body)
        inner = (caller, *enclosing)
    for child in ast.iter_child_nodes(node):
        yield child, caller, inner if child in body else enclosing


def _shape_value_location(node: ast.AST, parent: ast.AST) -> tuple[str, int] | None:
    if isinstance(parent, ast.Call) and node is parent.func:
        return None
    match node:
        case ast.Name(id=name, ctx=ast.Load()) | ast.Attribute(attr=name, ctx=ast.Load()):
            return name, node.lineno
    return None


_REGISTER_ATTRIBUTES = frozenset({"register"})


def _registration_decorators(function: _Function) -> Iterator[ast.expr]:
    """Find decorators that hand the definition to a dispatcher."""
    for decorator in function.decorator_list:
        expression = decorator.func if isinstance(decorator, ast.Call) else decorator
        match expression:
            case ast.Attribute(value=ast.Name(), attr=attribute) if attribute in _REGISTER_ATTRIBUTES:
                yield decorator


@dataclass
class _PythonShapeSites:
    """Collect calls and function value references with their lexical owners."""

    path: str
    identities: dict[int, str]
    links: Mapping[ast.Call, _ShapeLink] = field(default_factory=dict)
    calls: list[CallSite] = field(default_factory=list)
    references: list[CallSite] = field(default_factory=list)
    strings: list[tuple[str, int]] = field(default_factory=list)

    def walk(
        self, node: ast.AST, caller: str | None = None, enclosing: tuple[str, ...] = (),
    ) -> None:
        """Visit each expression and record calls and loaded names in their scopes."""
        for child, owner, body_owners in _shape_children(node, caller, enclosing, self.identities):
            if isinstance(child, ast.Call) and (target := _dotted(child.func)) is not None:
                name = target.rpartition(".")[2]
                link = self.links.get(child)
                if link is None:
                    self.calls.append(CallSite(
                        name, target, self.path, child.lineno, owner,
                        namespace=SourceLanguage.PYTHON.call_namespace,
                    ))
                else:
                    self.calls.append(CallSite(
                        name, target, self.path, child.lineno, owner,
                        definition=link.definition, exact=not link.unresolved,
                        unresolved=link.unresolved, dispatch_name=link.name,
                        namespace=SourceLanguage.PYTHON.call_namespace,
                    ))
            if (value := _shape_value_location(child, node)) is not None:
                name, line = value
                self.references.append(CallSite(
                    name, name, self.path, line, owner, body_owners,
                    namespace=SourceLanguage.PYTHON.call_namespace,
                ))
            self.record_literal_or_registration(child, owner, body_owners)
            self.walk(child, owner, body_owners)

    def record_literal_or_registration(
        self, node: ast.AST, caller: str | None, enclosing: tuple[str, ...],
    ) -> None:
        match node:
            case ast.Constant(value=str(value)):
                self.strings.append((value, node.lineno))
            case ast.FunctionDef() | ast.AsyncFunctionDef() if id(node) in self.identities:
                self.references.extend(
                    CallSite(node.name, node.name, self.path, decorator.lineno, caller, enclosing,
                             definition=self.identities[id(node)],
                             namespace=SourceLanguage.PYTHON.call_namespace)
                    for decorator in _registration_decorators(node)
                )


def _references(node: ast.AST, links: Mapping[ast.AST, str | None] | None = None) -> set[str]:
    """The names or exact definitions a test function mentions."""
    overrides = links or {}
    names: set[str] = set()
    spelling: str | None = None
    for child in ast.walk(node):
        match child:
            case ast.Name(id=name) | ast.Attribute(attr=name):
                spelling = overrides.get(child, name)
            case _:
                spelling = overrides.get(child)
        if spelling:
            names.add(spelling)
    return names


def _test_functions(
    nodes: Sequence[ast.AST], *, in_test: bool, found: set[str],
    links: Mapping[ast.AST, str | None] | None = None,
) -> None:
    """Collect the names the test functions mention into found."""
    for node in nodes:
        if not isinstance(
            node, (ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)
        ):
            _test_functions(list(ast.iter_child_nodes(node)), in_test=in_test, found=found, links=links)
            continue
        if not isinstance(node, ast.ClassDef) and (
            in_test or node.name.startswith("test")
        ):
            found.update(_references(node, links))
            continue
        _test_functions(
            node.body, in_test=_inside_test(node, in_test=in_test), found=found, links=links,
        )


def _inside_test(node: ast.AST, *, in_test: bool) -> bool:
    """Whether the body of a class or function keeps a walk inside a test."""
    if not isinstance(node, ast.ClassDef):
        return in_test
    return in_test or node.name.startswith("Test") or node.name.endswith(
        ("Test", "Tests")
    )


def _assignment_targets(node: ast.AST) -> Sequence[ast.expr]:
    match node:
        case ast.Assign(targets=targets):
            return targets
        case ast.AnnAssign(target=target, value=value) if value is not None:
            return (target,)
        case _:
            return ()


def _module_values(node: ast.AST, scope: str = "") -> Iterator[tuple[str, str]]:
    """Read classes and assignment bindings in module and class scopes."""
    if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
        return
    if isinstance(node, ast.ClassDef):
        yield scope, node.name
        scope += f"{node.name}."
    for target in _assignment_targets(node):
        for name in assignment_names(target):
            yield scope, name
    for child in ast.iter_child_nodes(node):
        yield from _module_values(child, scope)


@contextmanager
def _indexing_shape(path: str) -> Iterator[None]:
    try:
        yield
    except RecursionError as error:
        raise GateError(f"cannot index {path}: {error}") from error


def _file_index(
    relative: str, source: str | ast.Module, *, is_test: bool = False,
) -> FileIndex[_PythonFunction]:
    """Index the declarations before resolving calls across all selected files."""
    tree = read_python(relative, source).tree if isinstance(source, str) else source
    with _indexing_shape(relative):
        entries = {
            (node, scope): Definition(relative, function_identity(node, scope.prefix), start_line(node))
            for node, scope in _collect_definitions(tree.body, _DefinitionScope(), overload_bindings(tree))
        }
        definitions = distinguish(list(entries.values()))
        tables = boolean_tables(tree.body, scoped=True)
        functions = tuple(
            _PythonFunction(
                identity=item.identity, path=relative, name=item.name, node=node,
                start_line=item.start_line, end_line=node.end_lineno or node.lineno,
                final_name=node.name, module_tables=tables, is_method=scope.in_class,
                binding_scope=scope.prefix if scope.file_scope else None,
            )
            for (node, scope), item in zip(entries, definitions, strict=True)
        )
        values = tuple(_module_values(tree))
    return FileIndex(functions, (), frozenset(), is_test, values=values)


def _shape_direct_tests(tree: ast.Module, links: Mapping[ast.Call, _ShapeLink]) -> frozenset[str]:
    names: set[str] = set()
    overrides: dict[ast.AST, str | None] = {
        call.func: link.name if link.unresolved else link.definition for call, link in links.items()
    }
    _test_functions(tree.body, in_test=False, found=names, links=overrides)
    return frozenset(names)


def _own_names(node: ast.FunctionDef | ast.AsyncFunctionDef) -> list[str]:
    """A method's implicit receiver is not one of its own parameters."""
    names = [
        argument.arg
        for argument in [
            *node.args.posonlyargs,
            *node.args.args,
            *node.args.kwonlyargs,
            node.args.vararg,
            node.args.kwarg,
        ]
        if argument is not None
    ]
    return names[1:] if names[0:1] and names[0] in ("self", "cls") else names


def _arguments(call: ast.Call) -> tuple[list[str], int] | None:
    """Collect forwarded names and constants, rejecting unpacking and computed arguments."""
    options = {option.arg: option.value for option in call.keywords}
    if None in options:
        return None
    named = []
    constants = 0
    for value in [*call.args, *options.values()]:
        match value:
            case ast.Name(id=name):
                named.append(name)
            case ast.Constant():
                constants += 1
            case _:
                return None
    return named, constants


def _wrapper_call(call: ast.Call, own: list[str]) -> Wrapper | None:
    """The wrapper the call makes, when its callee is not an own parameter."""
    callee = _dotted(call.func)
    values = _arguments(call)
    if values is None or callee is None or callee in own:
        return None
    named, constants = values
    forwarding = sorted(named) != sorted(own)
    if not named or forwarding:
        return None
    return Wrapper(callee, tuple(named), constants)


def _wrapper(node: ast.FunctionDef | ast.AsyncFunctionDef) -> Wrapper | None:
    """The call the body forwards every own parameter to, if it is one."""
    statements = code_body(node)
    if len(statements) != 1:
        return None
    statement = statements[0]
    if not isinstance(statement, (ast.Expr, ast.Return)):
        return None
    value = statement.value
    if isinstance(value, ast.Await):
        value = value.value
    if not isinstance(value, ast.Call):
        return None
    return _wrapper_call(value, _own_names(node))


def _normalised_tokens(node: ast.AST) -> tuple[str, ...]:
    """Compare structure independently of literal values and variable spelling."""
    if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
        node = ast.Module(body=code_body(node), type_ignores=[])
    text = ast.unparse(node)
    return tuple(
        _token_text(token)
        for token in tokenize.generate_tokens(io.StringIO(text).readline)
        if token.type not in _SKIPPED_TOKENS
        and token.type not in _DATA_TOKENS
    )


def _token_text(token: tokenize.TokenInfo) -> str:
    """A keyword stays itself; an identifier, number and literal do not.

    Each string literal is one token regardless of spelling, as is each
    number. For f-strings the start represents the whole literal prefix,
    the literal pieces carry data, and the end only closes the string.
    Only the interpolated expressions add structural tokens.
    """
    if token.type == tokenize.NAME and not keyword.iskeyword(token.string):
        return "ID"
    return _TOKEN_TEXTS.get(token.type, token.string)


_INSTANCE_VALUE_PARENTS = (ast.Call, ast.keyword, ast.List, ast.Tuple, ast.Set, ast.Dict, ast.Starred)


def _shape_class_value(
    bindings: _GeneralityPython, scope: _GeneralityScope, node: ast.expr, parent: ast.AST,
) -> ast.ClassDef | None:
    """Resolve a class or instance passed as a value, excluding receivers and callees."""
    match parent:
        case ast.Attribute() | ast.ClassDef() | ast.Subscript():
            return None
        case ast.Call(func=callee) if callee is node:
            return None
    match bindings.resolve(scope, node):
        case ast.ClassDef() as cls:
            return cls
        case _GeneralityInstance(cls) if isinstance(parent, _INSTANCE_VALUE_PARENTS):
            return cls
    return None


def _external_base(bindings: _GeneralityPython, cls: ast.ClassDef) -> bool:
    """Recognize inheritance whose class is outside the indexed repository."""
    scope = bindings.positions[cls]
    bases = (base.value if isinstance(base, ast.Subscript) else base for base in cls.bases)
    return any(not isinstance(bindings.resolve(scope, base), ast.ClassDef) for base in bases)


def _shape_definitions(
    bindings: _GeneralityPython, indexes: Mapping[str, FileIndex[_PythonFunction]],
) -> tuple[dict[int, str], dict[ast.ClassDef, list[_PythonFunction]]]:
    identities: dict[int, str] = {}
    methods: dict[ast.ClassDef, list[_PythonFunction]] = defaultdict(list)
    for index in indexes.values():
        for function in index.functions:
            identities[id(function.node)] = function.identity
            owner = bindings.positions[function.node].owner
            if isinstance(owner, ast.ClassDef):
                methods[owner].append(function)
    return identities, methods


def _shape_owners(scope: _GeneralityScope, identities: Mapping[int, str]) -> Iterator[str]:
    while scope.parent is not None:
        if isinstance(scope.owner, _Function):
            yield identities[id(scope.owner)]
        scope = scope.parent


def _shape_class_references(
    bindings: _GeneralityPython, parents: Mapping[ast.AST, ast.AST],
    identities: Mapping[int, str], methods: Mapping[ast.ClassDef, Sequence[_PythonFunction]],
) -> dict[str, list[CallSite]]:
    references: dict[str, list[CallSite]] = defaultdict(list)
    for scope, expression in itertools.chain(bindings.value_references, bindings.expressions):
        cls = _shape_class_value(bindings, scope, expression, parents[expression])
        if cls is not None:
            enclosing = tuple(_shape_owners(scope, identities))
            caller = next(iter(enclosing), None)
            references[scope.path].extend(
                CallSite(function.final_name, function.name, scope.path, expression.lineno,
                         caller, enclosing, definition=function.identity,
                         namespace=SourceLanguage.PYTHON.call_namespace)
                for function in methods.get(cls, ())
            )
    return references


def _shape_protocol_methods(
    bindings: _GeneralityPython, methods: Mapping[ast.ClassDef, Sequence[_PythonFunction]],
) -> set[_Function]:
    return {
        function.node for cls, functions in methods.items() if _external_base(bindings, cls)
        for function in functions
    }


@dataclass(frozen=True)
class _ShapeLink:
    name: str
    definition: str | None = None
    unresolved: bool = False


type _ShapeClass = ast.ClassDef | type


def _shape_imported_package(scope: _GeneralityScope | None, package: str) -> bool:
    if scope is None:
        return False
    return any(
        module == package or module.startswith(package + ".") for module in scope.imported_modules
    )


def _shape_submodule(
    importing: _GeneralityScope, namespace: _GeneralityScope | None,
    imported: _GeneralityImport, name: str,
) -> _GeneralityImport | None:
    if namespace is not None and namespace.bindings.keys() & {"*", "__getattr__"}:
        return None
    module = f"{imported.module}.{name}"
    scopes = (importing, namespace)
    if imported.name == name or any(_shape_imported_package(scope, module) for scope in scopes):
        return _GeneralityImport(module, imported.directories)
    return None


def _shape_export(
    bindings: _GeneralityPython, importing: _GeneralityScope,
    imported: _GeneralityImport, path: tuple[str, ...],
) -> tuple[_GeneralityBinding, tuple[str, ...], _GeneralityScope]:
    """Follow an explicit export or a submodule established by an import."""
    if not path:
        return None, (), importing
    name, *members = path
    namespace = bindings._import_scope(imported)
    if namespace is not None and name in namespace.bindings:
        if "*" not in namespace.bindings:
            return namespace.lookup(name)[1], tuple(members), namespace
        return None, (), importing
    return _shape_submodule(importing, namespace, imported, name), tuple(members), importing


def _shape_imported_class(
    bindings: _GeneralityPython, owner: _GeneralityScope,
    binding: _GeneralityBinding, members: tuple[str, ...],
) -> _ShapeClass | None:
    seen: set[_GeneralityImport] = set()
    while isinstance(binding, _GeneralityImport):
        if binding in seen:
            return None
        seen.add(binding)
        path = (binding.name, *members) if binding.name else members
        binding, members, owner = _shape_export(bindings, owner, binding, path)
    return binding if isinstance(binding, ast.ClassDef) and not members else None


def _shape_class_name(
    bindings: _GeneralityPython, scope: _GeneralityScope, expression: ast.expr,
) -> _ShapeClass | None:
    """Follow only names or module members whose sole binding is a class statement."""
    parts = callee_parts(expression)
    if not parts:
        return None
    name, *members = parts
    owner, binding = scope.lookup(name)
    if "*" in owner.bindings:
        return None
    if parts == ("object",) and name not in owner.bindings:
        return object
    return _shape_imported_class(bindings, owner, binding, tuple(members))


def _shape_binds(bindings: _GeneralityPython, cls: _ShapeClass | None, name: str) -> bool:
    if not isinstance(cls, ast.ClassDef):
        return False
    namespace = bindings.scopes[cls].bindings
    return name in namespace or "*" in namespace


def _plain_class_statement(cls: ast.ClassDef) -> bool:
    return not (cls.decorator_list or cls.keywords or cls.type_params)


def _shape_class_proxy(
    cls: ast.ClassDef, bases: tuple[_ShapeClass | None, ...],
    proxies: dict[ast.ClassDef, type], bindings: _GeneralityPython,
) -> type | None:
    """Compute Python's order using empty classes. Source bodies and hooks never run."""
    if any(_shape_binds(bindings, base, "__init_subclass__") for base in bases):
        return None
    try:
        proxy_bases = tuple(proxies[base] if isinstance(base, ast.ClassDef) else object for base in bases)
        return type(cls.name, proxy_bases, {})
    except TypeError:
        return None


def _shape_ready_classes(
    pending: set[ast.ClassDef], bases: dict[ast.ClassDef, tuple[_ShapeClass | None, ...]],
    proxies: dict[ast.ClassDef, type],
) -> set[ast.ClassDef]:
    return {
        cls for cls in pending
        if all(base is object or base in proxies for base in bases[cls])
    }


def _shape_plain_classes(
    bindings: _GeneralityPython, bases: dict[ast.ClassDef, tuple[_ShapeClass | None, ...]],
) -> dict[ast.ClassDef, type]:
    """Classes with unknown bases, hooks or inconsistent orders have no proxy."""
    proxies: dict[ast.ClassDef, type] = {}
    pending = set(filter(_plain_class_statement, bases))
    while ready := _shape_ready_classes(pending, bases, proxies):
        pending.difference_update(ready)
        for cls in ready:
            if (proxy := _shape_class_proxy(cls, bases[cls], proxies, bindings)) is not None:
                proxies[cls] = proxy
    return proxies


def _shape_orders(proxies: dict[ast.ClassDef, type]) -> dict[ast.ClassDef, tuple[_ShapeClass, ...]]:
    nodes = {proxy: cls for cls, proxy in proxies.items()}
    return {cls: tuple(nodes.get(base, object) for base in proxy.__mro__) for cls, proxy in proxies.items()}


def _shape_mangle(cls: ast.ClassDef, name: str) -> str:
    owner = cls.name.lstrip("_")
    if owner and name.startswith("__") and not name.endswith("__"):
        return f"_{owner}{name}"
    return name


def _shape_method_bindings(
    cls: ast.ClassDef, scope: _GeneralityScope, name: str,
) -> Sequence[_GeneralityBinding]:
    direct = scope.bindings.get(name, ()) if _shape_mangle(cls, name) == name else ()
    private = name.removeprefix(f"_{cls.name.lstrip('_')}")
    if private != name and _shape_mangle(cls, private) == name:
        return (*direct, *scope.bindings.get(private, ()))
    return direct


def _shape_first(
    hierarchy: _ShapeHierarchy, order: tuple[_ShapeClass, ...], name: str,
) -> _ShapeLink:
    """Stop at the first binding, including bindings without a provable definition."""
    for cls in order:
        if not isinstance(cls, ast.ClassDef):
            continue
        scope = hierarchy.bindings.scopes[cls]
        items = _shape_method_bindings(cls, scope, name)
        if not items:
            continue
        match items:
            case [ast.FunctionDef() | ast.AsyncFunctionDef() as method] if (
                method in cls.body and id(method) in hierarchy.identities
            ):
                return _ShapeLink(method.name, hierarchy.identities[id(method)])
        return _ShapeLink(name, unresolved=True)
    return _ShapeLink(name)


def _shape_descendants(
    children: Mapping[_ShapeClass, set[ast.ClassDef]], cls: ast.ClassDef,
) -> Iterator[ast.ClassDef]:
    pending = {cls}
    seen: set[ast.ClassDef] = set()
    while pending:
        child = pending.pop()
        seen.add(child)
        yield child
        pending.update(children.get(child, set()) - seen)


def _shape_super_class(scope: _GeneralityScope) -> ast.ClassDef | None:
    """Find the class of a method that uses the built-in zero-argument super."""
    owner, _ = scope.lookup("super")
    match scope:
        case _GeneralityScope(
            owner=ast.FunctionDef() | ast.AsyncFunctionDef() as method,
            parent=_GeneralityScope(owner=ast.ClassDef() as cls),
        ) if (
            "super" not in owner.bindings
            and "*" not in owner.bindings
            and not _GeneralityPython._static(method)
            and bool(method.args.posonlyargs or method.args.args)
        ):
            return cls
    return None


@dataclass(frozen=True)
class _ShapeHierarchy:
    bindings: _GeneralityPython
    identities: Mapping[int, str]
    orders: dict[ast.ClassDef, tuple[_ShapeClass, ...]]
    children: Mapping[_ShapeClass, set[ast.ClassDef]]


def _shape_runtime_link(
    hierarchy: _ShapeHierarchy, runtime: ast.ClassDef, defining: ast.ClassDef, name: str,
) -> _ShapeLink:
    order = hierarchy.orders.get(runtime, ())
    if defining not in order:
        return _ShapeLink(name, unresolved=True)
    link = _shape_first(hierarchy, order[order.index(defining) + 1:], _shape_mangle(defining, name))
    return _ShapeLink(name, unresolved=True) if link.unresolved else link


def _shape_inherited(hierarchy: _ShapeHierarchy, cls: ast.ClassDef, name: str) -> _ShapeLink:
    reached = {
        _shape_runtime_link(hierarchy, runtime, cls, name)
        for runtime in _shape_descendants(hierarchy.children, cls)
    }
    unknown = _ShapeLink(name, unresolved=True)
    if unknown in reached:
        return unknown
    definitions = {link.definition: link for link in reached}
    definitions.pop(None, None)
    if len(definitions) > 1:
        return unknown
    return next(iter(definitions.values()), _ShapeLink(name))


def _shape_constructor(hierarchy: _ShapeHierarchy, cls: ast.ClassDef) -> _ShapeLink:
    order = hierarchy.orders.get(cls)
    if order is None or any(_shape_binds(hierarchy.bindings, base, "__new__") for base in order):
        return _ShapeLink("__init__", unresolved=True)
    return _shape_first(hierarchy, order, "__init__")


def _shape_link(
    hierarchy: _ShapeHierarchy, scope: _GeneralityScope, call: ast.Call,
) -> _ShapeLink | None:
    match call.func, call.args:
        case ast.Name(id="getattr"), [_, attribute, *_] if _string_literal(attribute) is None:
            return _ShapeLink("getattr", unresolved=True)
        case ast.Attribute(value=ast.Call(func=ast.Name(id="super"), args=[], keywords=[]), attr=name), _:
            cls = _shape_super_class(scope)
            if cls is not None:
                return _shape_inherited(hierarchy, cls, name)
        case (ast.Name() | ast.Attribute()), _:
            constructed = _shape_class_name(hierarchy.bindings, scope, call.func)
            if isinstance(constructed, ast.ClassDef):
                return _shape_constructor(hierarchy, constructed)
    return None


def _shape_subclasses(
    bases: dict[ast.ClassDef, tuple[_ShapeClass | None, ...]],
) -> dict[_ShapeClass, set[ast.ClassDef]]:
    children: dict[_ShapeClass, set[ast.ClassDef]] = defaultdict(set)
    for cls, direct in bases.items():
        for base in direct:
            if base is not None:
                children[base].add(cls)
    return children


def _shape_hierarchy(bindings: _GeneralityPython, identities: Mapping[int, str]) -> _ShapeHierarchy:
    bases = {
        cls: tuple(_shape_class_name(bindings, scope, base) for base in cls.bases) or (object,)
        for cls, scope in bindings.classes.items()
    }
    proxies = _shape_plain_classes(bindings, bases)
    return _ShapeHierarchy(bindings, identities, _shape_orders(proxies), _shape_subclasses(bases))


def _shape_links(hierarchy: _ShapeHierarchy) -> dict[str, dict[ast.Call, _ShapeLink]]:
    by_path: dict[str, dict[ast.Call, _ShapeLink]] = defaultdict(dict)
    for scope, expression in hierarchy.bindings.expressions:
        if isinstance(expression, ast.Call):
            if (link := _shape_link(hierarchy, scope, expression)) is not None:
                by_path[scope.path][expression] = link
    return by_path


_MODULE_FROM_SPEC = "importlib.util.module_from_spec"
_SPEC_FROM_FILE = "importlib.util.spec_from_file_location"


@dataclass(frozen=True)
class _ModuleObject:
    """Locate a module by its file and by the folders that hold its children."""

    origin: str | None = None
    folders: tuple[str, ...] = ()
    is_mapping: bool = False


@dataclass(frozen=True)
class _Supply:
    """Keep the names read on the way to one possible value, and the module that the value is."""

    reads: tuple[tuple[str, str], ...] = ()
    module: _ModuleObject | None = None
    refusal: str = ""
    spec: _ModuleObject | None = None


type _Supplies = AbstractSet[_Supply]
_NEW_VALUE = _Supply()


def _after(reads: tuple[tuple[str, str], ...], supplies: _Supplies) -> set[_Supply]:
    """Put earlier reads before those of each possible value."""
    return {replace(supply, reads=(*reads, *supply.reads)) for supply in supplies}


def _common[Item](groups: Iterable[Iterable[Item]]) -> tuple[set[Item], set[Item]]:
    """Separate what every group holds from what only some of them hold."""
    sets = [set(group) for group in groups]
    shared = set.intersection(*sets) if sets else set()
    return shared, set().union(*sets) - shared


@dataclass(frozen=True)
class _Use:
    """Keep every value that one name or member can have, with the place that reads it."""

    node: ast.Import | ast.ImportFrom | ast.Name | ast.Attribute
    name: str
    supplies: _Supplies

    @cached_property
    def reads(self) -> tuple[set[tuple[str, str]], set[tuple[str, str]]]:
        """Separate proved reads from those depending on the choice of binding."""
        return _common(supply.reads for supply in self.supplies)

    @property
    def refusals(self) -> set[str]:
        """List the reasons the source itself gives for a missing value."""
        return {supply.refusal for supply in self.supplies} - {""}

    def gaps(self, path: str, uncertain: set[str]) -> Iterator[DynamicEvaluation]:
        """Locate this selection when its name or module has no single source."""
        files = (dict(self.reads[1]).keys() | uncertain) - {path}
        if not files and not self.refusals:
            return
        reason = "; ".join(sorted(self.refusals)) or (
            f"its bindings give no single source among {', '.join(sorted(files))}"
        )
        yield DynamicEvaluation(path, self.node.lineno, f"name {self.name} ({reason})")


class _Given(IntEnum):
    """Rank whether a star import gives a name."""

    NO = 0
    MAYBE = 1
    YES = 2


class _ExportList(NamedTuple):
    """Keep the names a file gives to a star import, those it may give, and the most its own stars can add."""

    names: AbstractSet[str]
    possible: AbstractSet[str]
    others: _Given


def _is_literal_list(tree: ast.Module, bindings: Sequence[_GeneralityBinding], declared: set[str]) -> bool:
    """Tell whether one display of constant names is all that sets and mentions the export list."""
    mentions = [node for node in ast.walk(tree) if isinstance(node, ast.Name) and node.id == EXPORT_LIST]
    match bindings:
        case [ast.List(elts=items) | ast.Tuple(elts=items)]:
            return len(mentions) == 1 and len(items) == len(declared)
    return False


def _is_submodule(found: _Supplies, child: _ModuleObject | None, *, is_bound: bool) -> bool:
    """Tell whether a package's name can be nothing but its submodule."""
    allowed = {_Supply(module=child)} if is_bound else {_Supply(module=child), _NEW_VALUE}
    return child is not None and found <= allowed


class _NameSupplies:
    """Follow names, module members and direct forwarding bindings to the files that supply them."""

    def __init__(
        self, bindings: _GeneralityPython, loads: Mapping[tuple[str, int, int], Edge],
    ) -> None:
        self.bindings = bindings
        self.loads = loads
        self.module = cache(self._module)
        self.exports = cache(self._exports)

    def _module(self, name: str, folders: tuple[str, ...]) -> _ModuleObject | None:
        spec = self.bindings.discovery.spec(name, folders)
        if spec is None:
            return None
        return _ModuleObject(spec.origin, tuple(spec.submodule_search_locations or ()))

    def _exports(self, path: str) -> _ExportList:
        """Read what a file gives to a star import from its export list, or else from its public names."""
        tree = self.bindings.trees[path]
        bindings = self.bindings.lexical[tree].bindings
        if EXPORT_LIST not in bindings:
            public = {name for name in bindings if not name.startswith("_")}
            return _ExportList(public, frozenset(), _Given.YES)
        declared = declared_exports(tree)
        if _is_literal_list(tree, bindings[EXPORT_LIST], declared):
            return _ExportList(declared, frozenset(), _Given.NO)
        return _ExportList(declared, bindings.keys(), _Given.MAYBE)

    def scope(self, module: _ModuleObject | None) -> _GeneralityScope | None:
        """Give the module's own names when its file is among the read ones."""
        return self.bindings.modules.get(module.origin or "") if module is not None else None

    def files(self, supply: _Supply) -> set[str]:
        """Give the file of the module that a value is, when it is a read one."""
        scope = self.scope(supply.module)
        return {scope.path} if scope is not None else set()

    def child(self, module: _ModuleObject, name: str) -> _ModuleObject | None:
        """Find the submodule of a package."""
        return self.module(name, module.folders) if module.folders else None

    def loaded_names(self, path: str) -> Iterator[tuple[_GeneralityScope, ast.Name | ast.Attribute, str]]:
        """Visit each name or attribute that the file loads, with the scope that evaluates it."""
        lexical, tree = self.bindings.lexical, self.bindings.trees[path]
        pending: list[tuple[ast.AST, _GeneralityScope]] = [(tree, lexical[tree])]
        for node, outer in pending:
            scope = lexical.get(node, outer)
            match node:
                case ast.Name(id=name, ctx=ast.Load()) | ast.Attribute(attr=name, ctx=ast.Load()):
                    yield scope, node, name
            pending.extend((child, scope) for child in ast.iter_child_nodes(node))

    def is_imported(self, read: tuple[str, str]) -> bool:
        """Keep forwarded imports apart from the file's measured declarations."""
        path, name = read
        return self.bindings.lexical[self.bindings.trees[path]].imports_name(name)

    def used_names(
        self, path: str, declared: set[tuple[str, str]],
    ) -> tuple[frozenset[tuple[str, str]], tuple[DynamicEvaluation, ...]]:
        """Record each proved read and each uncertain selection at its own location."""
        used: set[tuple[str, str]] = set()
        gaps: set[DynamicEvaluation] = set()
        for scope, node, name in self.loaded_names(path):
            use = _Use(node, name, self.supplies(scope, node))
            used |= use.reads[0]
            selection = isinstance(node, ast.Attribute) or scope.lookup(name)[0].imports_name(name)
            if selection:
                gaps.update(use.gaps(path, set()))
        origins = (used & declared).union(filter(self.is_imported, used - declared))
        return frozenset(origins), tuple(sorted(gaps, key=attrgetter("line", "construct")))

    def imported(
        self, binding: _GeneralityImport, seen: frozenset[_SeenName],
    ) -> tuple[_ModuleObject | None, _Supplies]:
        """Resolve a direct module import or a selected member of that module."""
        module = self.module(binding.module, binding.directories)
        if module is None or not binding.name:
            return module, {_Supply(module=module)}
        if binding.name == "*":
            return module, set()
        return module, self.member(module, binding.name, seen)

    def supplies(
        self, scope: _GeneralityScope, value: _GeneralityBinding, seen: frozenset[_SeenName] = frozenset(),
    ) -> _Supplies:
        """List every value that an expression or a binding can have."""
        match value:
            case ast.Name(id=name):
                return self.named(scope, name, seen)
            case ast.Attribute(value=base, attr=name):
                return self.members(self.supplies(scope, base, seen), name, seen)
            case _GeneralityImport():
                return self.imported(value, seen)[1]
            case ast.Call():
                return self.loaded(scope, value, seen)
        return {_NEW_VALUE}

    def named(self, scope: _GeneralityScope, name: str, seen: frozenset[_SeenName]) -> _Supplies:
        """Follow a name to the bindings of the scope that owns it; a binding to itself adds nothing."""
        owner, _ = scope.lookup(name)
        if (owner, name) not in seen:
            return self.bound(owner, name, seen | {(owner, name)}) or {_NEW_VALUE}
        outer = owner.lexical_parent() if isinstance(owner.owner, ast.ClassDef) else None
        return self.named(outer, name, seen) if outer is not None else set()

    def bound(self, scope: _GeneralityScope, name: str, seen: frozenset[_SeenName]) -> _Supplies:
        """Join the values of each binding of a name in its scope, star imports included."""
        explicit = scope.bindings.get(name, ())
        ranks = self.starred(scope, name)
        found = set().union(
            *(self.supplies(scope, binding, seen) for binding in explicit),
            *(self.member(module, name, seen) for module, rank in ranks.items() if rank),
        )
        return found | {_NEW_VALUE} if _Given.MAYBE in ranks.values() else found

    def starred(
        self, scope: _GeneralityScope, name: str, seen: frozenset[_GeneralityScope] = frozenset(),
    ) -> dict[_ModuleObject, _Given]:
        """Rank the star imports of a scope; one of an unread file may give a name not bound otherwise."""
        ranks = {}
        for star in scope.bindings.get("*", ()):
            if isinstance(star, _GeneralityImport):
                module = self.module(star.module, star.directories) or _ModuleObject()
                source = self.scope(module)
                ranks[module] = (
                    self.exported(source, name, seen) if source is not None
                    else _Given(name not in scope.bindings)
                )
        return ranks

    def exported(self, scope: _GeneralityScope, name: str, seen: frozenset[_GeneralityScope]) -> _Given:
        """Rank whether a star import of the file gives the name; a doubtful one does not hide a builtin."""
        listed = self.exports(scope.path)
        if name in listed.names:
            return _Given.YES
        if scope in seen or listed.others is _Given.NO:
            return _Given.NO
        rank = max(self.starred(scope, name, seen | {scope}).values(), default=_Given.NO)
        rank = min(max(rank, _Given(name in listed.possible)), listed.others)
        return _Given.NO if rank is _Given.MAYBE and hasattr(builtins, name) else rank

    def members(self, bases: Iterable[_Supply], name: str, seen: frozenset[_SeenName]) -> _Supplies:
        """Read a name from each module that the base can be; a member of any other value is a new value."""
        found: set[_Supply] = set()
        for base in bases:
            found |= (
                _after(base.reads, self.member(base.module, name, seen)) if base.module is not None
                else {_NEW_VALUE}
            )
        return found

    def member(self, module: _ModuleObject, name: str, seen: frozenset[_SeenName] = frozenset()) -> _Supplies:
        """Read a name from a module: its own binding first, then its submodule."""
        scope, child = self.scope(module), self.child(module, name)
        if scope is None:
            return {_Supply(module=child)}
        key = scope, name
        found = self.bound(scope, name, seen | {key}) if key not in seen else set()
        if _is_submodule(found, child, is_bound=name in scope.bindings):
            return {_Supply(module=child)}
        if key in seen:
            return {_Supply(refusal=f"{scope.path} forwards {name} in a loop")}
        return _after(((scope.path, name),), found) or {self.unbound(module, scope, name)}

    def unbound(self, module: _ModuleObject, scope: _GeneralityScope, name: str) -> _Supply:
        """Refuse a name that the module's source does not bind, apart from what every module has."""
        is_special = name.startswith("__") and name.endswith("__")
        if is_special or module.is_mapping or name in scope.bindings:
            return _NEW_VALUE
        source = "computes" if "__getattr__" in scope.bindings else "does not bind"
        return _Supply(refusal=f"{scope.path} {source} {name}")

    def loaded(self, scope: _GeneralityScope, call: ast.Call, seen: frozenset[_SeenName]) -> _Supplies:
        """Only the graph's proved loader operations can supply module names."""
        target = ".".join(callee_parts(call.func))
        match call.args:
            case [spec] if target == _MODULE_FROM_SPEC:
                return {_Supply(module=item.spec) for item in self.supplies(scope, spec, seen)}
        edge = self.loads.get(_call_site(scope.path, call))
        if edge is None:
            return {_NEW_VALUE}
        file = self.bindings.imports.root / edge.target
        if target == _SPEC_FROM_FILE:
            return {_Supply(spec=_ModuleObject(str(file)))}
        folders = (str(file.parent),) if file.stem == "__init__" else ()
        return {_Supply(module=_ModuleObject(str(file), folders, edge.kind == module_graph.PATH_LOAD))}


def _entered_file(
    paths: Mapping[str, str], source: str, alias: ast.alias, module: _ModuleObject | None, found: _Supplies,
) -> ImportBinding | None:
    """Bind an imported name to its submodule when it is one, or else to a member of the module it names."""
    member: tuple[str, ...] = (alias.name,)
    match [*found]:
        case [_Supply(reads=(), module=_ModuleObject(origin=str(origin)))] if origin in paths:
            target, member = paths[origin], ()
        case _:
            if module is None or module.origin is None or module.origin not in paths:
                return None
            target = paths[module.origin]
    return ImportBinding(source, target, tuple((alias.asname or alias.name).split(".")), member)


@dataclass(frozen=True)
class _ModuleSelections:
    """Find the files that one source enters, and the files behind the members it selects there."""

    supplies: _NameSupplies
    evidence: DependencyEvidence
    source: str

    def edges(self, paths: Mapping[str, str]) -> Iterator[Edge]:
        """Give each dependency at the file entered, recording where its selected members lead."""
        uses, entered = [], set()
        for node, alias, imported in self.supplies.bindings.imported[self.source]:
            module, found = self.supplies.imported(imported, frozenset())
            if binding := _entered_file(paths, self.source, alias, module, found):
                self.evidence.bindings.append(binding)
                entered.add(binding.target)
                uses.append(_Use(node, alias.name, found))
                yield Edge(self.source, binding.target, node.lineno)
        for loaded in self.supplies.loaded_names(self.source):
            uses.extend(self._selected(*loaded))
        judge = partial(self._judge, entered=entered)
        yield from dict.fromkeys(itertools.chain.from_iterable(map(judge, uses)))

    def _selected(
        self, scope: _GeneralityScope, node: ast.Name | ast.Attribute, name: str,
    ) -> Iterator[_Use]:
        """Select an attribute read from a module, or a name that only a star import can supply."""
        match node:
            case ast.Name() if name not in scope.lookup(name)[0].bindings:
                yield _Use(node, name, self.supplies.supplies(scope, node))
            case ast.Attribute(value=base):
                bases = {_Supply(module=supply.module) for supply in self.supplies.supplies(scope, base)}
                if any(map(self.supplies.files, bases)):
                    yield _Use(node, name, self.supplies.members(bases, name, frozenset()))

    def _judge(self, use: _Use, entered: AbstractSet[str]) -> Iterator[Edge]:
        """Record the proved files behind a member, and give the module it hands over as a dependency."""
        handed = set().union(*map(self.supplies.files, use.supplies))
        shared, uncertain = _common(
            {*dict(supply.reads[1:]), *self.supplies.files(supply)} for supply in use.supplies
        )
        shared.discard(self.source)
        self.evidence.forwarded.extend(self._to(use, shared - handed))
        is_value = any(supply.reads for supply in use.supplies)
        yield from self._to(use, shared & handed if is_value else (shared & handed) - entered)
        self.evidence.unresolved_uses.extend(use.gaps(self.source, uncertain))

    def _to(self, use: _Use, targets: Iterable[str]) -> Iterator[Edge]:
        """Lead from the place of the use to each of these files."""
        return (Edge(self.source, target, use.node.lineno) for target in sorted(targets))


def _unreachable(tree: ast.Module) -> Iterator[int]:
    for parent in ast.walk(tree):
        for _, value in ast.iter_fields(parent):
            if suite := _statement_list(value):
                yield from _after_exit(suite)


def _after_exit(suite: list[ast.stmt]) -> Iterator[int]:
    exited = False
    for statement in suite:
        if not exited:
            exited = isinstance(statement, _EXIT_STATEMENTS)
            continue
        stack: list[ast.AST] = [statement]
        while stack:
            node = stack.pop()
            if isinstance(node, (ast.Yield, ast.YieldFrom)):
                break
            if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)):
                stack.extend(ast.iter_child_nodes(node))
        else:
            yield statement.lineno
            return


def _declared_names(indexes: Mapping[str, FileIndex[_PythonFunction]]) -> set[tuple[str, str]]:
    """List the file and name of each definition at module level."""
    return {
        (path, name) for path, index in indexes.items()
        for _namespace, scope, name in index.bindings(SourceLanguage.PYTHON) if not scope
    }


def _shape_bindings(
    bindings: _GeneralityPython,
    indexes: dict[str, FileIndex[_PythonFunction]],
    loads: Mapping[tuple[str, int, int], Edge],
) -> None:
    trees = bindings.trees
    identities, methods = _shape_definitions(bindings, indexes)
    links = _shape_links(_shape_hierarchy(bindings, identities))
    external = _shape_protocol_methods(bindings, methods)
    nodes = itertools.chain.from_iterable(ast.walk(tree) for tree in trees.values())
    references = _shape_class_references(bindings, _syntax_parents(nodes), identities, methods)
    modules = bindings.imports.identities(trees)
    supplies = _NameSupplies(bindings, loads)
    declared = _declared_names(indexes)
    for path, index in indexes.items():
        with _indexing_shape(path):
            sites = _PythonShapeSites(path, identities, links[path])
            sites.walk(trees[path])
            tests = _shape_direct_tests(trees[path], sites.links) if index.is_test else frozenset()
            origins, unresolved_uses = supplies.used_names(path, declared)
        indexes[path] = replace(
            index, calls=tuple(sites.calls), strings=tuple(sites.strings), tests=tests,
            functions=tuple(
                replace(function, has_external_base=function.node in external)
                for function in index.functions
            ),
            references=(*sites.references, *references.get(path, ())),
            unreachable=tuple(sorted(_unreachable(trees[path]))), module_names=modules[path],
            origins=origins, unresolved_uses=unresolved_uses,
        )


def _lexical_bindings(
    sources: _PythonBindingSource, trees: dict[str, ast.Module],
) -> _GeneralityPython:
    bindings = _GeneralityPython(sources)
    for path, tree in trees.items():
        with _indexing_shape(path):
            bindings.register_module(path, tree)
    bindings.link_outer_names()
    return bindings


def _spelled_calls(
    indexes: dict[str, FileIndex[_PythonFunction]], trees: Mapping[str, ast.Module],
) -> None:
    """Read calls and value references by their spelling, without resolving imports or receivers."""
    for path, index in indexes.items():
        with _indexing_shape(path):
            sites = _PythonShapeSites(path, {id(item.node): item.identity for item in index.functions})
            sites.walk(trees[path])
        indexes[path] = replace(index, calls=tuple(sites.calls), references=tuple(sites.references))


def measure_shape_facts(sources: ShapeSources) -> dict[str, FileIndex[_PythonFunction]]:
    """Index each live or historical Python file using the supplied revision bytes."""
    trees = {
        path: read_python(path, sources.root / path if content is None else content).tree
        for path, content in sources.contents.items()
    }
    indexes = {
        path: _file_index(path, tree, is_test=path in sources.suites)
        for path, tree in trees.items()
    }
    if sources.history is None:
        _shape_bindings(_lexical_bindings(sources, trees), indexes, sources.loads)
    elif sources.history == "calls":
        _spelled_calls(indexes, trees)
    return indexes


@dataclass(frozen=True)
class _Change:
    operator: str
    target: ast.stmt | ast.expr
    replacement_node: ast.AST | None = None
    delete: bool = False
    rule: str | None = None
    index: int = -1


_FLIPS: dict[type[ast.cmpop], tuple[type[ast.cmpop], str]] = {
    ast.Eq: (ast.NotEq, "!="),
    ast.NotEq: (ast.Eq, "=="),
    ast.Lt: (ast.GtE, ">="),
    ast.LtE: (ast.Gt, ">"),
    ast.Gt: (ast.LtE, "<="),
    ast.GtE: (ast.Lt, "<"),
    ast.In: (ast.NotIn, "not in"),
    ast.NotIn: (ast.In, "in"),
    ast.Is: (ast.IsNot, "is not"),
    ast.IsNot: (ast.Is, "is"),
}


def _self_comparison(left: ast.AST, right: ast.AST) -> bool:
    """Whether both sides are the same plain name or the same constant."""
    if isinstance(left, ast.Name) and isinstance(right, ast.Name):
        return left.id == right.id
    if isinstance(left, ast.Constant) and isinstance(right, ast.Constant):
        return ast.dump(left) == ast.dump(right)
    return False


@singledispatch
def _expression_changes(node: ast.AST) -> list[_Change]:
    return []


@_expression_changes.register
def _comparison_changes(node: ast.Compare) -> list[_Change]:
    changes = []
    for position, operator in enumerate(node.ops):
        flipped = _FLIPS.get(type(operator))
        if flipped is None:
            continue
        flipped_type, text = flipped
        changed = copy.deepcopy(node)
        changed.ops[position] = flipped_type()
        left = node.left if position == 0 else node.comparators[position - 1]
        right = node.comparators[position]
        rule = (
            "self-comparison"
            if _self_comparison(left, right) else None
        )
        changes.append(_Change(
            text, node, changed, rule=rule,
        ))
    return changes


@_expression_changes.register
def _boolean_changes(node: ast.BoolOp) -> list[_Change]:
    flipped = ast.Or if isinstance(node.op, ast.And) else ast.And
    changed = copy.deepcopy(node)
    changed.op = flipped()
    name = "or" if flipped is ast.Or else "and"
    return [_Change(name, node, changed)]


def _negation(target: ast.expr) -> _Change:
    changed = ast.UnaryOp(op=ast.Not(), operand=copy.deepcopy(target))
    return _Change("not", target, changed)


@_expression_changes.register
def _condition_changes(node: ast.If | ast.While | ast.IfExp) -> list[_Change]:
    return [_negation(node.test)]


@_expression_changes.register
def _comprehension_changes(node: ast.comprehension) -> list[_Change]:
    return [_negation(test) for test in node.ifs]


@_expression_changes.register
def _return_changes(node: ast.Return) -> list[_Change]:
    value = node.value
    if value is None:
        changed_return = ast.Return(value=ast.Constant(value=None))
        return [_Change(
            "return None", node, changed_return, rule="return None"
        )]
    if isinstance(value, ast.Constant) and isinstance(value.value, bool):
        changed = ast.Constant(value=not value.value)
        return [_Change(
            f"return {not value.value}", value, changed
        )]
    changed = ast.Constant(value=None)
    rule = "return None" if (
        isinstance(value, ast.Constant) and value.value is None
    ) else None
    return [_Change("return None", value, changed, rule=rule)]


def _integer_literal(value: int) -> ast.expr:
    """The expression source for an integer, negative sign included."""
    if value < 0:
        return ast.UnaryOp(op=ast.USub(), operand=ast.Constant(value=-value))
    return ast.Constant(value=value)


def _signed_constant(node: ast.AST) -> int | None:
    """The value of a minus before an integer, or None for another node."""
    if (
        isinstance(node, ast.UnaryOp)
        and isinstance(node.op, ast.USub)
        and isinstance(node.operand, ast.Constant)
        and not isinstance(node.operand.value, bool)
        and isinstance(node.operand.value, int)
    ):
        return -node.operand.value
    return None


@_expression_changes.register
def _signed_constant_changes(node: ast.UnaryOp) -> list[_Change]:
    """A minus before an integer is one constant, so -1 becomes 0."""
    signed = _signed_constant(node)
    if signed is None:
        return []
    value = signed + 1
    return [
        _Change("n+1", node, _integer_literal(value))
    ]


@_expression_changes.register
def _constant_changes(node: ast.Constant) -> list[_Change]:
    if isinstance(node.value, bool) or node.value is None:
        return []
    if isinstance(node.value, int):
        changed = _integer_literal(node.value + 1)
        return [_Change("n+1", node, changed)]
    if isinstance(node.value, str):
        changed = ast.Constant(value="")
        return [_Change("empty string", node, changed)]
    return []


def _node_changes(node: ast.AST) -> list[_Change]:
    changes = [_Change("delete", node, delete=True)] if isinstance(node, ast.stmt) else []
    return changes + _expression_changes(node)


def _skip_children(node: ast.AST) -> bool:
    """A nested definition's body and a signed literal's digit are not walked."""
    return isinstance(
        node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)
    ) or _signed_constant(node) is not None


def _walk(function: ast.FunctionDef | ast.AsyncFunctionDef) -> Iterator[ast.AST]:
    """The function's own nodes in source order, not a nested definition's."""
    pending: list[ast.AST] = list(reversed(function.body))
    while pending:
        node = pending.pop()
        yield node
        if _skip_children(node):
            continue
        pending.extend(reversed(list(ast.iter_child_nodes(node))))


def _raw_changes(function: ast.FunctionDef | ast.AsyncFunctionDef) -> list[_Change]:
    """Every candidate change, ordered by the source position it targets."""
    indexes = {id(node): index for index, node in enumerate(ast.walk(function))}
    changes = [
        replace(change, index=indexes[id(change.target)])
        for node in _walk(function)
        for change in _node_changes(node)
    ]
    return sorted(
        changes,
        key=lambda change: (change.target.lineno, change.target.col_offset),
    )


def _child_nodes(value: _AstField) -> list[ast.AST]:
    if isinstance(value, list):
        return [child for child in value if isinstance(child, ast.AST)]
    return [value] if isinstance(value, ast.AST) else []


def _parents(root: ast.AST) -> dict[int, tuple[ast.AST, str]]:
    found: dict[int, tuple[ast.AST, str]] = {}
    for parent in ast.walk(root):
        for name, value in ast.iter_fields(parent):
            for child in _child_nodes(value):
                found[id(child)] = (parent, name)
    return found


def _body(parent: ast.AST, name: str) -> list[ast.AST]:
    value = getattr(parent, name)
    assert isinstance(value, list)
    return value


def _mutation_statement_list(
    function: ast.FunctionDef | ast.AsyncFunctionDef, target: ast.AST,
    parents: dict[int, tuple[ast.AST, str]],
) -> list[ast.AST] | None:
    parent, name = parents.get(id(target), (None, ""))
    if parent is None or not isinstance(getattr(parent, name, None), list):
        return None
    return _body(parent, name)


def _is_function_only_statement(
    function: ast.FunctionDef | ast.AsyncFunctionDef, target: ast.AST,
    parents: dict[int, tuple[ast.AST, str]],
) -> bool:
    parent, name = parents.get(id(target), (None, ""))
    if parent is not function or name != "body":
        return False
    statements = [
        item for item in function.body
        if not is_docstring(item)
    ]
    return statements == [target]


def _statement(
    target: ast.AST, parents: dict[int, tuple[ast.AST, str]]
) -> ast.AST:
    """The statement TARGET is, or the constant expression statement holding it."""
    if isinstance(target, ast.stmt):
        return target
    parent, name = parents.get(id(target), (None, ""))
    if parent is not None and isinstance(parent, ast.Expr) and name == "value":
        return parent
    return target


def _docstring_change(
    function: ast.FunctionDef | ast.AsyncFunctionDef, target: ast.AST,
    parents: dict[int, tuple[ast.AST, str]],
) -> bool:
    """Whether TARGET is the first statement's string, the only docstring."""
    statement = _statement(target, parents)
    return bool(function.body) and function.body[0] is statement and is_docstring(statement)


def _constant_statement_change(
    target: ast.AST, parents: dict[int, tuple[ast.AST, str]]
) -> bool:
    """Whether TARGET is a bare constant statement, which cannot change behaviour."""
    statement = _statement(target, parents)
    return (
        isinstance(statement, ast.Expr)
        and isinstance(statement.value, ast.Constant)
    )


def _suppression(
    function: ast.FunctionDef | ast.AsyncFunctionDef, change: _Change,
    parents: dict[int, tuple[ast.AST, str]],
) -> str | None:
    if change.rule is not None:
        return change.rule
    if _docstring_change(function, change.target, parents):
        return "docstring"
    if _constant_statement_change(change.target, parents):
        return "constant statement"
    if (
        change.delete
        and _is_function_only_statement(function, change.target, parents)
    ):
        return "only statement"
    return None


def _function_index(
    module: ast.Module, function: ast.FunctionDef | ast.AsyncFunctionDef,
) -> int:
    """The walk index of FUNCTION's definition in MODULE."""
    wanted = (
        type(function), function.lineno, function.col_offset, function.name,
    )
    return next(
        index for index, node in enumerate(ast.walk(module))
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
        and (type(node), node.lineno, node.col_offset, node.name) == wanted
    )


def _ast_mutated(
    module: ast.Module, function_index: int, change: _Change,
) -> ast.Module:
    """A copy of MODULE with CHANGE applied to its target function."""
    mutated = copy.deepcopy(module)
    function = list(ast.walk(mutated))[function_index]
    target = list(ast.walk(function))[change.index]
    parents = _parents(function)
    parent, name = parents[id(target)]
    if change.delete:
        body = _body(parent, name)
        position = body.index(target)
        if len(body) == 1:
            body[position] = ast.copy_location(ast.Pass(), target)
        else:
            del body[position]
    else:
        assert change.replacement_node is not None
        replacement = copy.deepcopy(change.replacement_node)
        ast.copy_location(replacement, target)
        value = getattr(parent, name)
        if isinstance(parent, ast.JoinedStr) and _empty_string_edit(change):
            assert isinstance(target, ast.expr)
            parent.values.remove(target)
        elif isinstance(value, list):
            value[value.index(target)] = replacement
        else:
            setattr(parent, name, replacement)
    return mutated


def _mutated_line(change: _Change, source: str) -> str:
    """The original line with the changed expression, or its deletion marker."""
    target = change.target
    lines = source.split("\n")
    if change.delete:
        statement = lines[target.lineno - 1].encode("utf-8")
        end_column = target.end_col_offset if target.end_lineno == target.lineno else None
        first = statement[target.col_offset:end_column].decode("utf-8")
        return f"deleted: {first}"
    assert change.replacement_node is not None
    replacement = ast.unparse(change.replacement_node).encode("utf-8")
    start = target.lineno
    end = target.end_lineno or start
    before = lines[start - 1].encode("utf-8")[:target.col_offset]
    after = lines[end - 1].encode("utf-8")[target.end_col_offset:]
    return (before + replacement + after).decode("utf-8").strip()


@dataclass(frozen=True, kw_only=True)
class _MutationLocation:
    module: ast.Module
    function_index: int
    path: str
    original: str
    source: str


def _deletion_span(
    target: ast.stmt, lines: list[bytes], start: int, end: int,
) -> tuple[int, int]:
    start = _decorated_start(target, lines, start)
    end_line = lines[(target.end_lineno or target.lineno) - 1]
    if separator := re.match(rb"[ \t]*;[ \t]*", end_line[target.end_col_offset:]):
        return start, end + separator.end()
    before = lines[target.lineno - 1][:target.col_offset]
    if separator := re.search(rb";[ \t]*$", before):
        return start - len(separator.group()), end
    return start, end


def _decorated_start(target: ast.stmt, lines: list[bytes], start: int) -> int:
    if isinstance(target, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)) and target.decorator_list:
        for line in range(target.decorator_list[0].lineno - 1, -1, -1):
            prefix = lines[line][:target.col_offset + 1]
            if prefix.lstrip() == b"@":
                return start - sum(map(len, lines[line:target.lineno - 1]))
    return start


def _source_span(
    change: _Change, source: str, *, insert_pass: bool, fstring_text: bool,
) -> tuple[int, int, str]:
    """Locate the edit using the AST’s UTF-8 columns and physical LF lines."""
    lines = [line.encode("utf-8") + b"\n" for line in source.split("\n")]
    target = change.target
    start, end = _node_offsets(target, lines)
    if change.delete:
        assert isinstance(target, ast.stmt)
        start, end = _deletion_span(target, lines, start, end)
        return start, end, "pass" if insert_pass else ""
    assert change.replacement_node is not None
    return start, end, "" if fstring_text else ast.unparse(change.replacement_node)


def _node_offsets(target: ast.expr | ast.stmt, lines: list[bytes]) -> tuple[int, int]:
    start = sum(map(len, lines[:target.lineno - 1])) + target.col_offset
    end = sum(map(len, lines[:(target.end_lineno or target.lineno) - 1])) + (
        target.end_col_offset or target.col_offset
    )
    return start, end


def _empty_string_edit(change: _Change) -> bool:
    replacement = change.replacement_node
    return isinstance(replacement, ast.Constant) and replacement.value == ""


_MODULE_COMPILE_MODE = "exec"


_NAMESPACE_ATTRIBUTES = (PYTHON_NAMESPACE_FIELDS - {"__getattribute__"}) | {
    "__setattr__", "f_builtins", "f_locals",
}
_NAMESPACE_NAMES = _NAMESPACE_ATTRIBUTES | {
    "*", "__import__", "builtins", "eval", "exec", "globals", "locals", "setattr", "vars",
}


def _definition_scope(
    table: symtable.SymbolTable | None, owner: ast.ClassDef | ast.FunctionDef | ast.AsyncFunctionDef,
) -> symtable.SymbolTable | None:
    if table is None:
        return None
    kind = "class" if isinstance(owner, ast.ClassDef) else "function"
    definitions = {
        (str(child.get_type()), child.get_name(), child.get_lineno()): child
        for child in table.get_children()
    }
    return definitions.get((kind, owner.name, owner.lineno))


def _binding_scope(
    table: symtable.SymbolTable, module: ast.Module, function: ast.FunctionDef | ast.AsyncFunctionDef,
) -> symtable.SymbolTable | None:
    if function in module.body:
        return _definition_scope(table, function)
    for owner in module.body:
        if isinstance(owner, ast.ClassDef) and function in owner.body:
            return _definition_scope(_definition_scope(table, owner), function)
    return None


def _symbol_names(
    table: symtable.SymbolTable | None, predicate: Callable[[symtable.Symbol], bool],
) -> set[str]:
    if table is None:
        return set()
    return {symbol.get_name() for symbol in table.get_symbols() if predicate(symbol)}


def _unbound_reads(
    original: symtable.SymbolTable | None, mutated: symtable.SymbolTable | None,
    module: symtable.SymbolTable,
) -> set[str]:
    local_reads = _symbol_names(original, symtable.Symbol.is_local) & _symbol_names(
        original, symtable.Symbol.is_referenced,
    )
    global_reads = _symbol_names(mutated, symtable.Symbol.is_global) & _symbol_names(
        mutated, symtable.Symbol.is_referenced,
    )
    globals_bound = (
        _symbol_names(module, symtable.Symbol.is_assigned)
        | _symbol_names(module, symtable.Symbol.is_imported)
        | _symbol_names(module, symtable.Symbol.is_declared_global)
    )
    missing = (local_reads & global_reads) - globals_bound - vars(builtins).keys()
    return {name for name in missing if not (name.startswith("__") and name.endswith("__"))}


def _namespace_access(node: ast.AST, names: frozenset[str], writes: Collection[str] = ()) -> bool:
    match node:
        case ast.Attribute(attr=name, ctx=ast.Store()) if name in writes:
            return True
        case ast.Constant(value=value):
            return value in _NAMESPACE_ATTRIBUTES
        case (
            ast.Name(id=name) | ast.Attribute(attr=name) | ast.alias(name=name)
            | ast.FunctionDef(name=name) | ast.AsyncFunctionDef(name=name) | ast.ClassDef(name=name)
            | ast.ExceptHandler(name=name) | ast.MatchAs(name=name) | ast.MatchStar(name=name)
            | ast.TypeVar(name=name) | ast.TypeVarTuple(name=name) | ast.ParamSpec(name=name)
        ):
            return name in names
    return False


def _deletion_mutation(
    mutation: Mutation, changed: bytes, origin: _MutationLocation,
    function: ast.FunctionDef | ast.AsyncFunctionDef,
) -> Mutation:
    try:
        original = symtable.symtable(origin.source, origin.path, _MODULE_COMPILE_MODE)
        mutated = symtable.symtable(changed.decode("utf-8"), origin.path, _MODULE_COMPILE_MODE)
    except SyntaxError:
        return mutation
    missing = _unbound_reads(
        _binding_scope(original, origin.module, function),
        _binding_scope(mutated, origin.module, function),
        mutated,
    )
    if missing and not any(
        _namespace_access(node, _NAMESPACE_NAMES, missing) for node in ast.walk(origin.module)
    ):
        return replace(mutation, rule="deletion removes a retained local binding")
    return mutation


def _checked_mutation(
    mutation: Mutation, expected: str, origin: _MutationLocation,
    function: ast.FunctionDef | ast.AsyncFunctionDef,
) -> Mutation:
    original = origin.source.encode("utf-8")
    for candidate in (mutation, replace(mutation, replacement=f"({mutation.replacement})")):
        changed = candidate.apply(original)
        compiled = False
        try:
            if ast.dump(read_python(origin.path, changed).tree) == expected:
                compile(changed, origin.path, _MODULE_COMPILE_MODE)
                compiled = True
        except (SyntaxError, SourceReadError):
            compiled = False
        if compiled:
            if candidate.operator == "delete":
                return _deletion_mutation(candidate, changed, origin, function)
            return candidate
    return replace(mutation, rule="does not compile")


def _mutation(
    function: ast.FunctionDef | ast.AsyncFunctionDef,
    change: _Change,
    parents: dict[int, tuple[ast.AST, str]],
    *,
    origin: _MutationLocation,
) -> Mutation:
    rule = _suppression(function, change, parents)
    insert_pass = change.delete and (
        _mutation_statement_list(function, change.target, parents) == [change.target]
    )
    parent, _name = parents[id(change.target)]
    fstring_text = isinstance(parent, ast.JoinedStr) and _empty_string_edit(change)
    start, end, replacement = _source_span(
        change, origin.source, insert_pass=insert_pass, fstring_text=fstring_text,
    )
    mutation = Mutation(change.operator, change.target.lineno, start, end, replacement,
                        _mutated_line(change, origin.source), rule)
    if rule is not None:
        return mutation
    expected = ast.dump(_ast_mutated(origin.module, origin.function_index, change))
    if expected == origin.original:
        return replace(mutation, rule="unparsed source unchanged")
    return _checked_mutation(mutation, expected, origin, function)


def _mutations(
    function: ast.FunctionDef | ast.AsyncFunctionDef, source: str,
    path: str = "<mutation>",
) -> list[Mutation]:
    module = read_python(path, source).tree
    function_index = _function_index(module, function)
    module_function = list(ast.walk(module))[function_index]
    assert isinstance(module_function, (ast.FunctionDef, ast.AsyncFunctionDef))
    parents = _parents(module_function)
    original = ast.dump(module)
    return [
        _mutation(
            module_function,
            change,
            parents,
            origin=_MutationLocation(
                module=module, function_index=function_index, path=path, original=original, source=source
            ),
        )
        for change in _raw_changes(module_function)
    ]


def measure_mutants(function: FunctionShape, source: bytes) -> Mutants:
    """Generate the Python operators for the selected AST definition."""
    assert isinstance(function, _PythonFunction)
    return Mutants(_mutations(function.node, source.decode("utf-8"), function.path))


def _imported_from(node: ast.ImportFrom) -> set[str]:
    """The module names one 'from' import makes available."""
    base = node.module or ""
    modules = {base} if base else set()
    modules.update(
        f"{base}.{alias.name}" if base else alias.name
        for alias in node.names if alias.name != "*"
    )
    return modules


def _imported_modules(
    node: ast.Import | ast.ImportFrom, modules: set[str],
) -> None:
    """Add the module names one import statement makes available."""
    if isinstance(node, ast.Import):
        modules.update(alias.name for alias in node.names)
        return
    modules.update(_imported_from(node))


def _test_references(
    relative: str, source: str,
) -> tuple[set[str], set[str]]:
    """The names a test file mentions and the modules it imports."""
    tree = read_python(relative, source).tree
    names: set[str] = set()
    modules: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Name):
            names.add(node.id)
        elif isinstance(node, ast.Attribute):
            names.add(node.attr)
        elif isinstance(node, (ast.Import, ast.ImportFrom)):
            _imported_modules(node, modules)
    return names, modules


def _tests_by_function(
    root: Path, functions: list[FunctionShape],
    test_files: list[str], module_names: dict[str, frozenset[str]], *,
    read_source: Callable[[Path, str], str],
) -> dict[str, tuple[str, ...]]:
    references = {
        relative: _test_references(relative, read_source(root, relative))
        for relative in test_files
    }
    return {
        function.identity: tuple(
            relative for relative, (names, modules) in references.items()
            if function.final_name in names
            or not module_names[function.path].isdisjoint(modules)
        )
        for function in functions
    }


def _test_aliases(aliases: list[ast.alias], prefix: str) -> Iterable[tuple[str, str]]:
    return (
        (alias.asname or alias.name, f"{prefix}{alias.name}")
        for alias in aliases if alias.name != "*"
    )


def _test_import_bindings(nodes: list[ast.AST]) -> Iterable[tuple[str, str]]:
    for node in nodes:
        if isinstance(node, ast.Import):
            yield from _test_aliases(node.names, "")
        elif isinstance(node, ast.ImportFrom) and not node.level:
            yield from _test_aliases(node.names, f"{node.module}.")


def _test_load_paths(nodes: list[ast.AST]) -> set[str]:
    return {
        ".".join(callee_parts(node))
        for node in nodes
        if isinstance(node, (ast.Name, ast.Attribute)) and isinstance(node.ctx, ast.Load)
    }


def _qualify_test_paths(paths: set[str], local: str, imported: str) -> Iterable[str]:
    for path in paths:
        if path == local or path.startswith(f"{local}."):
            yield imported + path[len(local):]


def _bound_test_references(relative: str, source: str) -> set[str]:
    """Qualify explicit uses through a binding with one import path in this file."""
    nodes = list(ast.walk(read_python(relative, source).tree))
    paths = _test_load_paths(nodes)
    imports: dict[str, set[str]] = {}
    for local, imported in _test_import_bindings(nodes):
        imports.setdefault(local, set()).add(imported)
    return {
        qualified for local, targets in imports.items() if len(targets) == 1
        for qualified in _qualify_test_paths(paths, local, next(iter(targets)))
    }


_UNSTABLE_TEST_NAMES = _NAMESPACE_ATTRIBUTES | {
    "*", "eval", "exec", "globals", "locals", "vars", "setattr", "delattr", "patch", "__test__",
}


def _test_binding(node: ast.AST) -> str:
    match node:
        case ast.Global() | ast.Nonlocal() | ast.Attribute(ctx=ast.Store() | ast.Del()):
            return "*"
        case ast.Name(id=name, ctx=ast.Del()):
            return name
    if _namespace_access(node, _UNSTABLE_TEST_NAMES):
        return "*"
    return _bound_name(node) or ""


def _stable_test_imports(nodes: list[ast.AST], bindings: Counter[str]) -> dict[str, str]:
    return {
        local: target for local, target in _test_import_bindings(nodes)
        if bindings[local.split(".", 1)[0]] == 1
    }


def _test_callee(node: ast.expr, imports: dict[str, str]) -> str:
    paths = {".".join(callee_parts(node))}
    return next(
        (target for local, imported in imports.items()
         for target in _qualify_test_paths(paths, local, imported)),
        "",
    )


def _ordinary_test(
    node: ast.stmt, bindings: Counter[str], imports: dict[str, str],
) -> TypeGuard[ast.FunctionDef]:
    return (
        isinstance(node, ast.FunctionDef) and node.name.startswith("test_") and bindings[node.name] == 1
        and all(
            isinstance(mark, ast.Call) and _test_callee(mark.func, imports) == "pytest.mark.parametrize"
            for mark in node.decorator_list
        )
    )


def _test_function_calls(
    function: ast.FunctionDef, module_imports: dict[str, str], bindings: Counter[str],
) -> set[str]:
    imports = module_imports.copy()
    calls: set[str] = set()
    top_level = set(function.body)
    for node in _walk(function):
        if node in top_level:
            imports.update(_stable_test_imports([node], bindings))
        if isinstance(node, ast.Call):
            calls.add(_test_callee(node.func, imports))
    calls.discard("")
    return calls


def _exact_test_functions(relative: str, source: str) -> dict[str, set[str]]:
    tree = read_python(relative, source).tree
    if "::" in relative:
        return {}
    bindings = Counter(_test_binding(node) for node in ast.walk(tree))
    if bindings["*"]:
        return {}
    imports: dict[str, str] = {}
    functions: dict[str, set[str]] = {}
    for statement in tree.body:
        if _ordinary_test(statement, bindings, imports):
            functions[statement.name] = _test_function_calls(statement, imports, bindings)
        imports.update(_stable_test_imports([statement], bindings))
    return functions


def _exact_test_cohort(
    files: tuple[str, ...], functions: dict[str, dict[str, set[str]]], wanted: set[str],
) -> tuple[str, ...]:
    witnesses: list[str] = []
    for file in files:
        witnesses.extend(f"{file}::{name}" for name, calls in functions[file].items() if calls & wanted)
    if len(witnesses) == sum(max(1, len(functions[file])) for file in files):
        return ()
    return tuple(witnesses)


def _reference_rank(
    used: set[str], modules: frozenset[str], names: set[str], name: str,
) -> tuple[bool, int, int]:
    members = {
        path.removeprefix(f"{module}.")
        for module in modules for path in used if path.startswith(f"{module}.")
    }
    return name in members, len(names & members), len({member.split(".", 1)[0] for member in members})


def _preferred_test_cohort(
    function: FunctionShape, tests: tuple[str, ...], references: dict[str, set[str]],
    modules: frozenset[str], names: set[str],
) -> tuple[str, ...]:
    ranks = {test: _reference_rank(references[test], modules, names, function.name) for test in tests}
    best = max(ranks.values(), default=(False, 0, 0))
    preferred = tuple(test for test in tests if ranks[test] == best)
    return preferred if best != (False, 0, 0) and preferred != tests else ()


def _preferred_pytest_tests(
    functions: list[FunctionShape], tests: dict[str, tuple[str, ...]],
    module_names: dict[str, frozenset[str]], references: dict[str, set[str]],
    exact: dict[str, dict[str, set[str]]],
) -> dict[str, tuple[str, ...]]:
    names: dict[str, set[str]] = {}
    for function in functions:
        names.setdefault(function.path, set()).add(function.name)
    preferred = {}
    for function in functions:
        files = tests[function.identity]
        modules = module_names[function.path]
        selected = _preferred_test_cohort(function, files, references, modules, names[function.path])
        wanted = {f"{module}.{function.name}" for module in modules}
        preferred[function.identity] = _exact_test_cohort(selected or files, exact, wanted) or selected
    return preferred


def _mutation_test_cohorts(
    context: AdapterContext, functions: list[FunctionShape], test_files: list[str], test_runner: str,
    read_source: Callable[[Path, str], str],
) -> tuple[dict[str, tuple[str, ...]], dict[str, tuple[str, ...]]]:
    """Match Python tests to changed functions and rank the optional pytest cohorts."""
    imports = PythonImports.from_repository(context.root, context.config.python_import_roots)
    module_names = imports.identities(context.inventory_files)
    tests = _tests_by_function(
        context.root, functions, test_files, module_names, read_source=read_source,
    )
    if test_runner != "pytest":
        return tests, {}
    sources = {
        relative: read_source(context.root, relative)
        for relative in dict.fromkeys(itertools.chain.from_iterable(tests.values()))
    }
    references = {relative: _bound_test_references(relative, source) for relative, source in sources.items()}
    exact = {relative: _exact_test_functions(relative, source) for relative, source in sources.items()}
    return tests, _preferred_pytest_tests(functions, tests, module_names, references, exact)


def _retained_output(result: RunResult) -> str:
    if not result.output_truncated:
        return result.combined_text
    captured = len(result.stdout) + len(result.stderr)
    overlap = max(0, captured + len(result.output_tail) - result.output_bytes)
    tail = result.output_tail[max(0, overlap - 1):].partition(b"\n")[2]
    return result.combined_text + "\n" + tail.decode("utf-8", "replace")


def _completed_tests_reason(ran: int, skipped: int) -> str | None:
    if ran - skipped > 0:
        return None
    if ran == 0:
        return "0 tests ran"
    return f"{skipped} of {ran} tests skipped"


_SKIPPED_PATTERN = re.compile(r"\bskipped=([0-9]+)")
_COMPLETED_PATTERN = re.compile(r"^CompletedUnskippedTests: ([0-9]+)$", re.MULTILINE)
_UNITTEST_SUMMARY = re.compile(
    r"^Ran ([0-9]+) tests? in [^\n]*\n\n?(OK|FAILED|NO TESTS RAN)(?: \(([^\n]*)\))?$",
    re.MULTILINE,
)
_UNITTEST_EXIT_CODES = {"OK": (0,), "FAILED": (1,), "NO TESTS RAN": (0, 5)}


def _python_checks(context: AdapterContext) -> tuple[CheckDef, ...]:
    configured = tuple(context.config.checks[name] for name in context.check.required) or tuple(
        context.config.checks.values()
    )
    return tuple(check for check in configured if check.suite_language == SourceLanguage.PYTHON)


def _discover_directory(run: tuple[str, ...]) -> str:
    for index, argument in enumerate(run[:-1]):
        if argument == "-s":
            return run[index + 1].removeprefix("./").strip("/")
    return ""


@runtime_checkable
class _SuiteCommand(Protocol):
    @property
    def run(self) -> tuple[str, ...]:
        ...


def _test_discovery(context: AdapterContext) -> list[tuple[str, str]]:
    discovery = []
    for check in _python_checks(context):
        spec: AdapterSpec | _SuiteCommand = check.spec
        run: tuple[str, ...] = spec.run if isinstance(spec, _SuiteCommand) else ()
        pattern = InventoryClasses.DISCOVERY_PATTERN
        for index, argument in enumerate(run[:-1]):
            if argument == "-p":
                pattern = run[index + 1]
                break
        discovery.append((_discover_directory(run), pattern))
    return discovery


def _in_test_directory(relative: str, directory: str, test_paths: frozenset[str]) -> bool:
    """Report whether a file is test-flagged, or under an explicitly discovered directory."""
    if directory in ("", "."):
        return relative in test_paths
    return relative == directory or relative.startswith(directory + "/")


def _matches_discovery(
    relative: str, discovery: list[tuple[str, str]], test_paths: frozenset[str] = frozenset(),
) -> bool:
    name = PurePosixPath(relative).name
    return any(
        fnmatchcase(name, pattern)
        and (not directory or _in_test_directory(relative, directory, test_paths))
        for directory, pattern in discovery
    )


def _matching_test_paths(
    paths: Iterable[str], discovery: list[tuple[str, str]],
    test_paths: frozenset[str] = frozenset(),
) -> list[str]:
    return sorted(
        relative for relative in paths
        if PurePosixPath(relative).suffix in SourceLanguage.PYTHON.suffixes
        and _matches_discovery(relative, discovery, test_paths)
    )


def _pytest_test_file_paths(context: AdapterContext) -> list[str]:
    return _matching_test_paths(context.test_paths, [("", "test_*.py"), ("", "*_test.py")])


def _test_file_paths(context: AdapterContext) -> list[str]:
    discovery = _test_discovery(context)
    directory_rules = [
        (directory, pattern) for directory, pattern in discovery if directory
    ]
    if directory_rules:
        return _matching_test_paths(context.inventory_files, directory_rules, context.test_paths)
    return _matching_test_paths(context.test_paths, discovery or [("", InventoryClasses.DISCOVERY_PATTERN)])


def _mutation_test_files(context: AdapterContext, mode: str) -> list[str]:
    """List the test files a Python discovery mode runs for one function cohort."""
    return _pytest_test_file_paths(context) if mode == "pytest" else _test_file_paths(context)


def _bootstrap_command(import_roots: tuple[str, ...], *, script: bool = False) -> tuple[str, ...]:
    """Build the bootstrap script command that installs import roots and selects its mode."""
    mode = "script" if script else "unittest"
    return (str(Path(__file__).with_name("unittest_bootstrap.py")), str(len(import_roots)),
            *import_roots, mode)


def _script_argv(
    argv: tuple[str, ...], import_roots: tuple[str, ...], script_index: int,
) -> tuple[str, ...]:
    return (*argv[:script_index], *_bootstrap_command(import_roots, script=True), *argv[script_index:])


def _discover_argv(
    relative: str, tools_dir: Path, import_roots: tuple[str, ...] = (".",),
) -> list[str]:
    path = PurePosixPath(relative)
    start = path.parent.as_posix() or "."
    return [
        sys.executable, "-I", "-B", *python_tool_args(tools_dir),
        *_bootstrap_command(import_roots), "discover", "-s", start, "-p", path.name,
    ]


def _budget_result(argv: list[str]) -> RunResult:
    return RunResult(
        argv=tuple(argv), execution=ExecutionOutcome.BUDGET, returncode=None, timed_out=True
    )


def _run_one_test(attempt: MutationAttempt, relative: str, deadline: float) -> RunResult:
    argv = _discover_argv(relative, attempt.tools_dir, attempt.import_roots)
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        return _budget_result(argv)
    with Scratch.suite_environment(attempt.environment) as environment:
        result = run(
            argv, cwd=attempt.copy_root, env=environment,
            limits=RunLimits(budget_seconds=remaining),
        )
        subject = (
            attempt.stage if attempt.function is None
            else f"{attempt.stage} for {attempt.function.identity}"
        )
        label = f"{subject}: {relative} ({attempt.copy_root.name})"
        attempt.leftovers.extend(result.leftovers(environment, label))
        return result


def _first_failure(
    failure: RunResult | None, result: RunResult
) -> RunResult | None:
    if failure is not None:
        return failure
    return result if result.returncode != 0 else None


def _completed_unskipped(text: str) -> int | None:
    completed = _COMPLETED_PATTERN.findall(text)
    return int(completed[-1]) if completed else None


def _unittest_evidence(result: RunResult) -> tuple[int, int, str | None]:
    """Read a complete unittest summary and require agreement with the process exit."""
    text = _retained_output(result)
    summaries = _UNITTEST_SUMMARY.findall(text)
    if not summaries:
        return 0, 0, "pattern did not match: no native unittest summary in test output"
    ran_text, status, details = summaries[-1]
    ran = int(ran_text)
    expected = _UNITTEST_EXIT_CODES[status]
    if result.returncode not in expected:
        expected_text = " or ".join(map(str, expected))
        return ran, 0, (
            f"exit status {result.returncode} disagrees with unittest outcome {status} "
            f"(expected {expected_text})"
        )
    completed = _completed_unskipped(text)
    if completed is not None:
        return ran, max(ran - completed, 0), None
    skipped = _SKIPPED_PATTERN.findall(details)
    return ran, int(skipped[-1]) if skipped else 0, None


def _unittest_file(
    attempt: MutationAttempt, relative: str, deadline: float, failure: RunResult | None,
) -> tuple[CohortResult | None, RunResult | None, tuple[int, int] | str | None]:
    """Run one discovered test file, raising on signal and reporting budget refusal."""
    result = _run_one_test(attempt, relative, deadline)
    identity = attempt.function.identity if attempt.function is not None else "unknown function"
    refusal = _pytest_execution_refusal(result, attempt, f"mutation: {attempt.stage} for {identity}")
    if refusal is not None:
        return replace(refusal, failed=failure is not None), failure, None
    if attempt.remaining() <= 0:
        return CohortResult(completed=False, over_budget=True), failure, None
    ran, skipped, reason = _unittest_evidence(result)
    return None, _first_failure(failure, result), (ran, skipped) if reason is None else reason


def _unittest_result(
    failure: RunResult | None, ran: int, skipped: int, refusal: str | None,
) -> CohortResult:
    """Score the cohort's aggregated unittest summaries as mutation evidence."""
    return _unittest_outcome(
        failure, refusal or _completed_tests_reason(ran, skipped),
    )


def _unittest_outcome(failure: RunResult | None, reason: str | None) -> CohortResult:
    detail: str | None = None
    if failure is not None:
        detail = failure.stderr_text.strip() or failure.stdout_text.strip()
    return CohortResult(
        completed=reason is None, failed=failure is not None, reason=reason, error=detail,
    )


@dataclass(frozen=True, kw_only=True)
class _UnittestRun:
    failure: RunResult | None
    ran: int
    skipped: int
    refusal: str | None


def _run_unittest_files(attempt: MutationAttempt) -> CohortResult | _UnittestRun:
    assert attempt.tests
    deadline = time.monotonic() + attempt.seconds
    failure: RunResult | None = None
    ran_total = 0
    skipped_total = 0
    refusal: str | None = None
    for relative in attempt.tests:
        if attempt.remaining() <= 0:
            return CohortResult(completed=False, failed=failure is not None, over_budget=True)
        outcome, failure, counts = _unittest_file(attempt, relative, deadline, failure)
        if outcome is not None:
            return outcome
        if isinstance(counts, str):
            refusal = counts
        else:
            assert counts is not None
            ran_total += counts[0]
            skipped_total += counts[1]
    if attempt.remaining() <= 0:
        return CohortResult(completed=False, over_budget=True)
    return _UnittestRun(
        failure=failure, ran=ran_total, skipped=skipped_total, refusal=refusal,
    )


def _run_unittest(attempt: MutationAttempt) -> CohortResult:
    outcome = _run_unittest_files(attempt)
    if isinstance(outcome, CohortResult):
        return outcome
    return _unittest_result(outcome.failure, outcome.ran, outcome.skipped, outcome.refusal)


@dataclass(frozen=True)
class _PytestEvidence:
    collected: tuple[str, ...]
    executed: tuple[str, ...]
    assertions: tuple[str, ...]


@dataclass(frozen=True, kw_only=True)
class _PytestSession:
    source_root: Path
    copy_root: Path
    seconds: float
    tools_dir: Path
    total_budget_cut: bool
    import_roots: tuple[str, ...]
    environment: Mapping[str, str] | None = None
    subject_identity: str = ""
    leftovers: list[Scratch.RunLeftover] = field(default_factory=list)
    remaining: Callable[[], float] | None = None

    def over_budget(self) -> bool:
        return self.remaining is not None and self.remaining() <= 0


def _pytest_names(receipt: Mapping[str, JsonValue], key: str) -> tuple[str, ...]:
    names = array_of(receipt.get(key), str, f"invalid {key} in pytest evidence")
    if len(set(names)) != len(names):
        raise ValueError(f"duplicate {key} in pytest evidence")
    return tuple(sorted(names))


def _read_pytest_evidence(report: Path, returncode: int | None) -> _PytestEvidence:
    receipt = mapping(load_json(report.read_text(encoding="utf-8")), "invalid pytest evidence")
    errors = _pytest_names(receipt, "errors")
    if receipt.get("unavailable") is True:
        raise UnsupportedError("; ".join(errors[:3]))
    if errors:
        raise ValueError("; ".join(errors[:3]))
    cohorts = {key: _pytest_names(receipt, key) for key in _PytestEvidence.__annotations__}
    evidence = _PytestEvidence(**cohorts)
    if (reason := _pytest_evidence_reason(evidence, returncode)) is not None:
        raise ValueError(reason)
    return evidence


def _pytest_evidence_reason(evidence: _PytestEvidence, returncode: int | None) -> str | None:
    if not set(evidence.assertions) <= set(evidence.executed) <= set(evidence.collected):
        return "inconsistent collection and execution in pytest evidence"
    if returncode != int(bool(evidence.assertions)):
        return f"pytest exited {returncode} without a verified test outcome"
    return None


def _run_pytest(
    tests: tuple[str, ...],
    target: str,
    *,
    stage: str,
    session: _PytestSession,
) -> CohortResult:
    copy_root = session.copy_root
    report = copy_root.with_suffix(".pytest.json")
    environment = (
        copy_environment(session.source_root, copy_root)
        if session.environment is None else dict(session.environment)
    )
    if session.over_budget():
        return CohortResult(completed=False, over_budget=True)
    subject = f"mutation: pytest {stage} for {session.subject_identity or target}"
    with Scratch.suite_environment(environment) as env:
        result = run(
            ProcessSupervisor.script_command(
                Path(__file__).with_name("pytest_mutation_run.py"),
                [
                    str(session.source_root), str(report), target,
                    json.dumps(session.import_roots), *tests,
                ],
                prefix=(sys.executable, "-I", "-B", *python_tool_args(session.tools_dir)),
            ),
            cwd=copy_root, env=env, limits=RunLimits(budget_seconds=session.seconds),
        )
        session.leftovers.extend(result.leftovers(env, f"{subject} ({copy_root.name})"))
    return _pytest_result(result, report, subject, session)


def _pytest_execution_refusal(
    result: RunResult, session: _PytestSession | MutationAttempt, subject: str,
) -> CohortResult | None:
    """Require a completed child before inspecting unittest or pytest evidence."""
    execution = ExecutionOutcome.from_execution(result.execution)
    if execution.completed:
        return None
    if execution.signal:
        raise GateError(f"{subject} terminated by signal {result.signal_number}")
    if isinstance(session, MutationAttempt):
        return CohortResult(
            completed=False, over_budget=execution.budget, unavailable=execution.error,
            error=result.failure_reason,
        )
    if not execution.budget:
        raise UnsupportedError(f"{subject} could not complete: {result.failure_reason}")
    if session.total_budget_cut:
        return CohortResult(completed=False, over_budget=True)
    raise GateError(f"{subject} timed out after {session.seconds:g} s")


def _pytest_result(
    result: RunResult, report: Path, subject: str, session: _PytestSession,
) -> CohortResult:
    refusal = _pytest_execution_refusal(result, session, subject)
    if refusal is not None:
        return refusal
    if session.over_budget():
        return CohortResult(completed=False, over_budget=True)
    try:
        evidence = _verify_pytest_report(result, report, subject)
    except GateError:
        if session.over_budget():
            return CohortResult(completed=False, over_budget=True)
        raise
    if session.over_budget():
        return CohortResult(completed=False, over_budget=True)
    return CohortResult(completed=True, evidence=evidence)


def _verify_pytest_report(result: RunResult, report: Path, subject: str) -> _PytestEvidence:
    try:
        return _read_pytest_evidence(report, result.returncode)
    except (OSError, ValueError) as error:
        detail = result.stderr_text.strip() or result.stdout_text.strip()
        raise GateError(f"{subject} could not be verified: {error}\n{detail[-2000:]}") from error


def _pytest_session(attempt: MutationAttempt, subject: str) -> _PytestSession:
    return _PytestSession(
        source_root=attempt.source_root,
        copy_root=attempt.copy_root,
        seconds=attempt.seconds,
        tools_dir=attempt.tools_dir,
        total_budget_cut=attempt.budget_cut,
        import_roots=attempt.import_roots,
        environment=attempt.environment, leftovers=attempt.leftovers,
        subject_identity=subject,
        remaining=attempt.remaining,
    )


def _run_test_file(attempt: MutationAttempt) -> CohortResult:
    """Run one unchanged Python test file through its discovery mode."""
    if attempt.mode == "pytest":
        target = attempt.tests[0]
        result = _run_pytest(
            attempt.tests, target, stage=attempt.stage, session=_pytest_session(attempt, target),
        )
        if not result.completed:
            return result
        evidence = result.evidence
        assert isinstance(evidence, _PytestEvidence)
        if evidence.assertions:
            return CohortResult(
                completed=True, failed=True,
                error="failed: " + ", ".join(evidence.assertions[:3]),
            )
        return result
    outcome = _run_unittest_files(attempt)
    if isinstance(outcome, CohortResult):
        return outcome
    return _unittest_outcome(outcome.failure, outcome.refusal)


def _run_mutation_cohort(attempt: MutationAttempt) -> CohortResult:
    """Run one Python cohort in a mutation copy through its discovery mode."""
    assert attempt.function is not None
    if attempt.mode == "pytest":
        result = _run_pytest(
            attempt.tests, attempt.function.path, stage=attempt.stage,
            session=_pytest_session(attempt, attempt.function.identity),
        )
        if not result.completed:
            return result
        evidence = result.evidence
        assert isinstance(evidence, _PytestEvidence)
        assert attempt.baseline is not None
        original = attempt.baseline.evidence
        assert isinstance(original, _PytestEvidence)
        if (evidence.collected, evidence.executed) != (original.collected, original.executed):
            raise GateError(
                f"mutation: pytest mutant run for {attempt.function.identity} "
                "collected or executed different tests from the original"
            )
        if not evidence.executed:
            raise GateError(
                f"mutation: pytest mutant run for {attempt.function.identity} "
                "executed zero selected tests"
            )
        return CohortResult(completed=True, failed=bool(evidence.assertions), evidence=evidence)
    return _run_unittest(attempt)


def _pytest_family(nodes: tuple[str, ...], prefix: str) -> tuple[str, ...]:
    selected = []
    for node in nodes:
        if node == prefix or node.startswith(f"{prefix}["):
            selected.append(node)
    return tuple(selected)


def _combine_pytest_baseline(
    answers: Mapping[str, JsonValue], tests: tuple[str, ...],
) -> CohortResult:
    collected: set[str] = set()
    executed: set[str] = set()
    found = False
    for token in tests:
        relative, delimiter, function = token.partition("::")
        evidence = _decode_pytest_baseline(answers[relative]).evidence
        if evidence is None:
            continue
        assert isinstance(evidence, _PytestEvidence)
        found = True
        if delimiter:
            prefix = f"{relative}::{function}"
            collected.update(_pytest_family(evidence.collected, prefix))
            executed.update(_pytest_family(evidence.executed, prefix))
        else:
            collected.update(evidence.collected)
            executed.update(evidence.executed)
    if not found:
        return CohortResult(completed=True)
    return CohortResult(
        completed=True,
        evidence=_PytestEvidence(tuple(sorted(collected)), tuple(sorted(executed)), ()),
    )


def _encode_pytest_baseline(result: CohortResult) -> JsonObject:
    evidence = result.evidence
    if evidence is None:
        return {"evidence": None}
    assert isinstance(evidence, _PytestEvidence)
    return {
        "evidence": {
            key: list(value)
            for key, value in (
                ("collected", evidence.collected),
                ("executed", evidence.executed),
                ("assertions", evidence.assertions),
            )
        },
    }


def _decode_pytest_baseline(value: JsonValue) -> CohortResult:
    row = mapping(value, "mutation baseline")
    raw = row.get("evidence")
    if raw is None:
        return CohortResult(completed=True)
    evidence_row = mapping(raw, "mutation baseline evidence")
    evidence = _PytestEvidence(**{
        key: _pytest_names(evidence_row, key) for key in _PytestEvidence.__annotations__
    })
    return CohortResult(completed=True, evidence=evidence)


def _required_command_argv(
    root: Path, run: tuple[str, ...], import_roots: tuple[str, ...],
) -> tuple[str, ...]:
    prefix = (sys.executable, "-I", "-B", *python_tool_args(tool_cache_dir().resolve()))
    counted = PolicyTable.expand_workers(run, Workers.default)
    argv = PolicyTable.expand_python(counted, prefix)
    script_index = len(prefix)
    try:
        shards = python_tests.uses_shard_runner(root, run)
    except OSError:
        shards = False
    if shards:
        worker_prefix = (*prefix, *_bootstrap_command(import_roots, script=True))
        return (
            *_script_argv(argv, import_roots, script_index),
            "--workers", str(Workers.default()), "--python-prefix", json.dumps(worker_prefix),
            *environment_option(),
        )
    index = script_index if run[0] == "{python}" else 1
    return _unittest_bootstrap_argv(argv, import_roots, index)


def _unittest_bootstrap_argv(
    argv: tuple[str, ...], import_roots: tuple[str, ...], index: int,
) -> tuple[str, ...]:
    if argv[0] != sys.executable and not re.fullmatch(r"python(?:3(?:\.\d+)?)?", Path(argv[0]).name):
        return argv
    index = python_argument_start(argv, index)
    if argv[index:index + 2] == ("-m", "unittest"):
        return (*argv[:index], *_bootstrap_command(import_roots), *argv[index + 2:])
    if index < len(argv) and argv[index].endswith(".py"):
        return _script_argv(argv, import_roots, index)
    return argv


def _required_unittest_reason(result: RunResult, remaining: float) -> str | None:
    if remaining <= 0:
        return "budget exhausted before evidence verification"
    ran, skipped, reason = _unittest_evidence(result)
    if reason is not None:
        return reason
    return _completed_tests_reason(ran, skipped)


def required_mutation_suite(context: AdapterContext, check: CheckDef) -> MutationSuite | None:
    """Build the isolated required-suite command for a Python test check."""
    spec: AdapterSpec | _SuiteCommand = check.spec
    if check.suite_language != SourceLanguage.PYTHON or not isinstance(spec, _SuiteCommand):
        return None
    tests = tuple(_test_file_paths(context))
    command = _required_command_argv(
        context.root, spec.run, context.config.python_import_roots,
    )
    return MutationSuite(
        command, tests or (check.id,),
        verify=_required_unittest_reason,
    )


def _discovery_mode(checks: list[CheckDef]) -> str:
    for check in checks:
        spec: AdapterSpec | _SuiteCommand = check.spec
        if isinstance(spec, _SuiteCommand) and any("pytest" in word for word in spec.run):
            return "pytest"
    return "unittest"


MUTATION_RUNNER = MutationRunner(
    discovery_mode=_discovery_mode,
    modes=("unittest", "pytest"),
    freeze=lambda mode: mode == "pytest",
    run_cohort=_run_mutation_cohort,
    run_file=_run_test_file,
    combine_baseline=_combine_pytest_baseline,
    encode_baseline=_encode_pytest_baseline,
    test_files=_mutation_test_files,
    cohorts=_mutation_test_cohorts,
)
