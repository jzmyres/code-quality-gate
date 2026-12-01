"""Mutation testing for the functions a diff adds or changes.

The adapter selects the production functions a diff touches, generates a fixed
set of statement and expression mutations for each, and runs the test files
that name the function or import its module against a copy of the repository.
A mutant the tests catch is killed; one they do not catch is a finding.

Comparison mutants use the operator's complement and its source spelling.
"""
from __future__ import annotations

import ast
import copy
import json
import os
import shutil
import sys
import tempfile
import time
from .policy import IntegerBounds
from .gate_result import RatchetEvidence
from collections.abc import Callable, Iterable, Iterator, Mapping
from dataclasses import dataclass, field, replace
from fnmatch import fnmatchcase
from functools import singledispatch
from pathlib import Path, PurePosixPath
from typing import Protocol, TypedDict, runtime_checkable

from .files import read_utf8
from . import module_graph, python_lang, shape
from .files import DiffBase, select_files, diff_base
from .gate_result import AdapterContext, CheckResult, evaluate_ratchet, ratchet_error, ratchet_result
from .json_input import load_json
from .languages import ShapeSources, is_test_path
from .policy import (
    DEFAULT_PYTHON_IMPORT_ROOTS,
    CheckDef,
    ConfigError,
    GateError as GateError,
    ParsedSpec,
    integer,
    optional_string,
    string,
)
from .python_crap import is_docstring
from .ratchet import Domain as Domain, Finding, Location
from .runner import RunLimits, RunResult, execution_outcome, mark_step, run as run
from .tools import tool_cache_dir

METRIC_VERSION = "python-mutation/1"
DEFAULT_MUTANT_SECONDS = 10
DEFAULT_FUNCTION_MUTANTS = 20
DEFAULT_RUN_SECONDS = 300
SCOPES = ("changed",)
_DEFAULT_TEST_PATTERN = "test*.py"


@dataclass(frozen=True)
class MutationSpec:
    """Set the comparison scope and budgets for generating and exercising Python mutants."""
    scope: str
    base: str
    mutant_seconds: int
    function_mutants: int
    run_seconds: int
    test_runner: str = "unittest"
    import_roots: tuple[str, ...] = DEFAULT_PYTHON_IMPORT_ROOTS


def budget(spec: MutationSpec) -> int:
    """Bound the adapter's total execution allowance from its configured mutation budget."""
    return spec.run_seconds


def parse_spec(
    raw: dict[str, object], root: Path, path: Path, full_key: str
) -> ParsedSpec:
    """Parse the changed-scope base and the three mutation budgets."""
    scope = optional_string(raw, "scope", "changed", path, full_key)
    if scope not in SCOPES:
        raise ConfigError(
            f"{path}: {full_key}.scope: expected changed; got {scope!r}"
        )
    test_runner = optional_string(raw, "test_runner", "unittest", path, full_key)
    if test_runner not in ("unittest", "pytest"):
        raise ConfigError(
            f"{path}: {full_key}.test_runner: expected unittest or pytest; got {test_runner!r}"
        )
    spec = MutationSpec(
        scope,
        string(raw, "base", path, f"{full_key}.base"),
        integer(
            raw,
            "mutant_seconds",
            path,
            f"{full_key}.mutant_seconds",
            bounds=IntegerBounds(default=DEFAULT_MUTANT_SECONDS, minimum=1),
        ),
        integer(
            raw,
            "function_mutants",
            path,
            f"{full_key}.function_mutants",
            bounds=IntegerBounds(default=DEFAULT_FUNCTION_MUTANTS, minimum=1),
        ),
        integer(
            raw,
            "run_seconds",
            path,
            f"{full_key}.run_seconds",
            bounds=IntegerBounds(default=DEFAULT_RUN_SECONDS, minimum=1),
        ),
        test_runner,
    )
    return ParsedSpec(spec, METRIC_VERSION, ("static",), threshold=0, diff_reference=spec.base)


@dataclass(frozen=True)
class _Mutation:
    """One generated or suppressed change to a function."""

    operator: str
    line: int
    column: int
    end_line: int
    end_column: int
    replacement: str
    index: int
    replacement_node: ast.AST | None = None
    delete: bool = False
    delete_pass: bool = False
    rule: str | None = None
    mutated_line: str = ""
    mutated_source: str = ""


@dataclass(frozen=True)
class _Change:
    operator: str
    target: ast.stmt | ast.expr
    replacement: str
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
            text, node, ast.unparse(changed), changed, rule=rule,
        ))
    return changes


@_expression_changes.register
def _boolean_changes(node: ast.BoolOp) -> list[_Change]:
    flipped = ast.Or if isinstance(node.op, ast.And) else ast.And
    changed = copy.deepcopy(node)
    changed.op = flipped()
    name = "or" if flipped is ast.Or else "and"
    return [_Change(name, node, ast.unparse(changed), changed)]


def _negation(target: ast.expr) -> _Change:
    changed = ast.UnaryOp(op=ast.Not(), operand=copy.deepcopy(target))
    return _Change("not", target, f"not ({ast.unparse(target)})", changed)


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
            "return None", node, "return None", changed_return, rule="return None"
        )]
    if isinstance(value, ast.Constant) and isinstance(value.value, bool):
        changed = ast.Constant(value=not value.value)
        return [_Change(
            f"return {not value.value}", value, ast.unparse(changed), changed
        )]
    changed = ast.Constant(value=None)
    rule = "return None" if (
        isinstance(value, ast.Constant) and value.value is None
    ) else None
    return [_Change("return None", value, "None", changed, rule=rule)]


def _integer_literal(value: int) -> ast.expr:
    """The expression source for an integer, negative sign included."""
    return ast.parse(str(value), mode="eval").body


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
        _Change("n+1", node, str(value), _integer_literal(value))
    ]


@_expression_changes.register
def _constant_changes(node: ast.Constant) -> list[_Change]:
    if isinstance(node.value, bool) or node.value is None:
        return []
    if isinstance(node.value, int):
        changed = _integer_literal(node.value + 1)
        return [_Change("n+1", node, str(node.value + 1), changed)]
    if isinstance(node.value, str):
        changed = ast.Constant(value="")
        return [_Change("empty string", node, "''", changed)]
    return []


def _node_changes(node: ast.AST) -> list[_Change]:
    changes = [_Change("delete", node, "", delete=True)] if isinstance(node, ast.stmt) else []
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


def _child_nodes(value: object) -> list[ast.AST]:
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


def _statement_list(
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
    return (
        bool(function.body)
        and function.body[0] is statement
        and isinstance(statement, ast.Expr)
        and isinstance(statement.value, ast.Constant)
        and isinstance(statement.value.value, str)
    )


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


def _replace_target(root: ast.AST, index: int, change: _Change) -> None:
    """Apply CHANGE to the node at INDEX in ROOT's walk order."""
    target = list(ast.walk(root))[index]
    parents = _parents(root)
    parent, name = parents[id(target)]
    if change.delete:
        body = _body(parent, name)
        position = body.index(target)
        if len(body) == 1:
            body[position] = ast.copy_location(ast.Pass(), target)
        else:
            del body[position]
        return
    assert change.replacement_node is not None
    replacement = copy.deepcopy(change.replacement_node)
    ast.copy_location(replacement, target)
    value = getattr(parent, name)
    if isinstance(value, list):
        value[value.index(target)] = replacement
    else:
        setattr(parent, name, replacement)


def _ast_mutated(
    module: ast.Module, function_index: int, change: _Change,
) -> ast.Module:
    """A copy of MODULE with CHANGE applied to its target function."""
    mutated = copy.deepcopy(module)
    function = list(ast.walk(mutated))[function_index]
    _replace_target(function, change.index, change)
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


def _generated_rule(
    mutated_source: str, original: str, path: str,
) -> str | None:
    """The rule that suppresses a mutant, when the mutant source is not one."""
    if mutated_source == original:
        return "unparsed source unchanged"
    try:
        compile(mutated_source, path, "exec")
    except SyntaxError:
        return "does not compile"
    return None


@dataclass(frozen=True, kw_only=True)
class _MutationLocation:
    module: ast.Module
    function_index: int
    path: str
    original: str
    source: str


@dataclass(frozen=True, kw_only=True)
class _PytestSession:
    source_root: Path
    copy_root: Path
    seconds: float
    tools_dir: Path
    total_budget_cut: bool
    import_roots: tuple[str, ...]


@dataclass(frozen=True, kw_only=True)
class _MutationSelection:
    tests: dict[str, tuple[str, ...]]
    selected: dict[str, bytes]


@dataclass(frozen=True, kw_only=True)
class _BaselineSession:
    root: Path
    spec: MutationSpec
    start: float
    tools_dir: Path


@dataclass(frozen=True, kw_only=True)
class _MutationSession:
    spec: MutationSpec
    start: float
    root: Path
    copies: _Copies
    numbers: list[int]
    tools_dir: Path


@dataclass(frozen=True, kw_only=True)
class _MutationInputs:
    functions: list[python_lang.ShapeFunction]
    tests: dict[str, tuple[str, ...]]
    preferred: dict[str, tuple[str, ...]]
    selected: dict[str, bytes]


@dataclass(frozen=True, kw_only=True)
class _MutationSummary:
    functions: list[python_lang.ShapeFunction]
    records: list[_MutationRecord]
    test_files: list[str]
    base: DiffBase
    measured: Domain
    findings: list[Finding]


def _mutation(
    function: ast.FunctionDef | ast.AsyncFunctionDef,
    change: _Change,
    parents: dict[int, tuple[ast.AST, str]],
    *,
    origin: _MutationLocation,
) -> _Mutation:
    target = change.target
    rule = _suppression(function, change, parents)
    delete_pass = bool(
        change.delete
        and _statement_list(function, target, parents) == [target]
    )
    mutated_source = ast.unparse(
        _ast_mutated(origin.module, origin.function_index, change)
    )
    if rule is None:
        rule = _generated_rule(mutated_source, origin.original, origin.path)
    return _Mutation(
        change.operator,
        target.lineno,
        target.col_offset,
        target.end_lineno or target.lineno,
        target.end_col_offset or target.col_offset,
        change.replacement,
        change.index,
        change.replacement_node,
        change.delete,
        delete_pass,
        rule,
        _mutated_line(change, origin.source),
        mutated_source,
    )


def _mutations(
    function: ast.FunctionDef | ast.AsyncFunctionDef, source: str, limit: int,
    path: str = "<mutation>",
) -> list[_Mutation]:
    module = ast.parse(source)
    function_index = _function_index(module, function)
    module_function = list(ast.walk(module))[function_index]
    assert isinstance(module_function, (ast.FunctionDef, ast.AsyncFunctionDef))
    parents = _parents(module_function)
    original = ast.unparse(module)
    found: list[_Mutation] = []
    generated = 0
    for change in _raw_changes(module_function):
        mutation = _mutation(
            module_function,
            change,
            parents,
            origin=_MutationLocation(
                module=module, function_index=function_index, path=path, original=original, source=source
            ),
        )
        found.append(mutation)
        if mutation.rule is None:
            generated += 1
            if generated >= limit:
                break
    return found


def _changed_functions(
    context: AdapterContext, spec: MutationSpec, base: DiffBase, *,
    read_source: Callable[[Path, str], str] | None = None,
) -> list[python_lang.ShapeFunction]:
    diff = shape.diff_lines(context.root, base.commit)
    selected, _classes = select_files(context.config, context.check, context.files, context.classes)
    paths = shape.scoped_paths([path for path in selected if not is_test_path(path)], spec, diff)
    read = read_source or read_utf8
    indexes = {
        relative: python_lang.file_index(relative, read(context.root, relative))
        for relative in paths
    }
    historical = shape.BaseSources(context.root, base.commit)
    contents = {
        path: historical.blob(path) for path in sorted(diff.paths.intersection(paths, historical.paths))
    }
    previous = python_lang.measure_shape_facts(ShapeSources(context.root, contents))
    before = shape.index_definitions(previous, paths)
    return sorted(
        shape.changed_functions(indexes, before),
        key=lambda function: (function.path, function.start_line),
    )


def _selected_test_files(context: AdapterContext) -> list[str]:
    selected: list[str] = []
    for check in context.config.checks.values():
        if check.adapter == "python_tests":
            files, _names = select_files(
                context.config, check, context.inventory_files, context.classes
            )
            selected.extend(files)
    return selected


def _discover_directory(run: tuple[str, ...]) -> str:
    for index, argument in enumerate(run[:-1]):
        if argument == "-s":
            return run[index + 1].removeprefix("./").strip("/")
    return ""


def _discover_pattern(run: tuple[str, ...]) -> str:
    for index, argument in enumerate(run[:-1]):
        if argument == "-p":
            return run[index + 1]
    return _DEFAULT_TEST_PATTERN


@runtime_checkable
class _SuiteCommand(Protocol):
    @property
    def run(self) -> tuple[str, ...]:
        ...


def _test_discovery(context: AdapterContext) -> list[tuple[str, str]]:
    discovery = []
    for check in context.config.checks.values():
        if check.adapter != "python_tests":
            continue
        spec = check.spec
        run = spec.run if isinstance(spec, _SuiteCommand) else ()
        discovery.append((_discover_directory(run), _discover_pattern(run)))
    return discovery


def _in_test_directory(relative: str, directory: str) -> bool:
    if directory in ("", "."):
        return is_test_path(relative)
    return relative == directory or relative.startswith(directory + "/")


def _matches_discovery(relative: str, discovery: list[tuple[str, str]]) -> bool:
    name = PurePosixPath(relative).name
    return any(
        fnmatchcase(name, pattern)
        and (not directory or _in_test_directory(relative, directory))
        for directory, pattern in discovery
    )


def _fallback_test_paths(context: AdapterContext) -> list[str]:
    selected = _selected_test_files(context) or context.inventory_files
    return [
        relative for relative in selected
        if is_test_path(relative)
    ]


def _matching_test_paths(
    paths: Iterable[str], discovery: list[tuple[str, str]],
) -> list[str]:
    return sorted(
        relative for relative in paths
        if relative.endswith(".py") and _matches_discovery(relative, discovery)
    )


def _pytest_test_file_paths(context: AdapterContext) -> list[str]:
    return _matching_test_paths(
        _fallback_test_paths(context), [("", "test_*.py"), ("", "*_test.py")],
    )


def _test_file_paths(context: AdapterContext) -> list[str]:
    discovery = _test_discovery(context)
    directory_rules = [
        (directory, pattern) for directory, pattern in discovery if directory
    ]
    if directory_rules:
        return _matching_test_paths(context.inventory_files, directory_rules)
    return _matching_test_paths(
        _fallback_test_paths(context), discovery or [("", _DEFAULT_TEST_PATTERN)],
    )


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
    tree = python_lang.parse_tree(relative, source)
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
    root: Path, functions: list[python_lang.ShapeFunction],
    test_files: list[str], module_names: dict[str, frozenset[str]], *,
    read_source: Callable[[Path, str], str] = read_utf8,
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
        ".".join(module_graph.callee_parts(node))
        for node in nodes
        if isinstance(node, (ast.Name, ast.Attribute)) and isinstance(node.ctx, ast.Load)
    }


def _qualify_test_paths(paths: set[str], local: str, imported: str) -> Iterable[str]:
    for path in paths:
        if path == local or path.startswith(f"{local}."):
            yield imported + path[len(local):]


def _bound_test_references(relative: str, source: str) -> set[str]:
    """Qualify explicit uses through a binding with one import path in this file."""
    nodes = list(ast.walk(python_lang.parse_tree(relative, source)))
    paths = _test_load_paths(nodes)
    imports: dict[str, set[str]] = {}
    for local, imported in _test_import_bindings(nodes):
        imports.setdefault(local, set()).add(imported)
    return {
        qualified for local, targets in imports.items() if len(targets) == 1
        for qualified in _qualify_test_paths(paths, local, next(iter(targets)))
    }


def _reference_rank(
    used: set[str], modules: frozenset[str], names: set[str], name: str,
) -> tuple[bool, int, int]:
    members = {
        path.removeprefix(f"{module}.")
        for module in modules for path in used if path.startswith(f"{module}.")
    }
    return name in members, len(names & members), len({member.split(".", 1)[0] for member in members})


def _preferred_test_cohort(
    function: python_lang.ShapeFunction, tests: tuple[str, ...], references: dict[str, set[str]],
    modules: frozenset[str], names: set[str],
) -> tuple[str, ...]:
    ranks = {test: _reference_rank(references[test], modules, names, function.name) for test in tests}
    best = max(ranks.values(), default=(False, 0, 0))
    if best == (False, 0, 0):
        return ()
    preferred = tuple(test for test in tests if ranks[test] == best)
    return () if preferred == tests else preferred


def _preferred_pytest_tests(
    functions: list[python_lang.ShapeFunction], tests: dict[str, tuple[str, ...]],
    root: Path, module_names: dict[str, frozenset[str]], *,
    read_source: Callable[[Path, str], str],
) -> dict[str, tuple[str, ...]]:
    references = {
        relative: _bound_test_references(relative, read_source(root, relative))
        for relative in dict.fromkeys(relative for cohort in tests.values() for relative in cohort)
    }
    names: dict[str, set[str]] = {}
    for function in functions:
        names.setdefault(function.path, set()).add(function.name)
    return {
        function.identity: _preferred_test_cohort(
            function, tests[function.identity], references, module_names[function.path], names[function.path],
        )
        for function in functions
    }


def _copy_directory(copy_root: Path, name: str) -> Path:
    path = copy_root / name
    path.mkdir(parents=True, exist_ok=True)
    return path


def _inherited_path(source_root: Path, copy_root: Path) -> str:
    """PATH, absolute, with each entry inside SOURCE_ROOT moved into COPY_ROOT."""
    source = Path(os.path.realpath(source_root))
    copy = Path(os.path.realpath(copy_root))
    entries = []
    for entry in os.environ.get("PATH", "").split(os.pathsep):
        resolved = Path(os.path.realpath(entry))
        if resolved.is_relative_to(source):
            entries.append(str(copy / resolved.relative_to(source)))
        else:
            entries.append(str(resolved))
    return os.pathsep.join(entries)


def _environment(
    source_root: Path, copy_root: Path, tools_dir: Path
) -> dict[str, str]:
    """The allowlisted environment for a test running inside the copy."""
    from .python_tests import test_environment

    exported = test_environment([sys.executable, "-I", "-B"])
    environment = {
        name: os.environ[name]
        for name in ("LANG", "LC_ALL")
        if name in os.environ
    }
    if "PATH" in os.environ:
        environment["PATH"] = _inherited_path(source_root, copy_root)
    environment.update({
        name: exported[name]
        for name in ("QG_PYTHON", "PYTHONDONTWRITEBYTECODE")
    })
    environment["PWD"] = str(copy_root)
    environment["HOME"] = str(_copy_directory(copy_root, "home"))
    environment["TMPDIR"] = str(_copy_directory(copy_root, "tmp"))
    environment["QG_TOOLS_DIR"] = str(tools_dir)
    return environment


def _discover_argv(relative: str) -> list[str]:
    path = PurePosixPath(relative)
    start = path.parent.as_posix() or "."
    return [
        sys.executable, "-I", "-B", "-m", "unittest", "discover",
        "-s", start, "-p", path.name,
    ]


def _budget_result(argv: list[str]) -> RunResult:
    return RunResult(
        argv=tuple(argv), execution="budget", returncode=None, timed_out=True
    )


def _run_one_test(
    source_root: Path, copy_root: Path, relative: str, deadline: float,
    tools_dir: Path,
) -> RunResult:
    argv = _discover_argv(relative)
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        return _budget_result(argv)
    return run(
        argv, cwd=copy_root, env=_environment(source_root, copy_root, tools_dir),
        limits=RunLimits(budget_seconds=remaining),
    )


def _first_failure(
    failure: RunResult | None, result: RunResult
) -> RunResult | None:
    if failure is not None:
        return failure
    return result if result.returncode != 0 else None


def _result_or_failure(
    result: RunResult, failure: RunResult | None
) -> RunResult:
    return failure if failure is not None else result


def _run_unittest(
    source_root: Path, copy_root: Path, tests: tuple[str, ...], seconds: float,
    tools_dir: Path,
) -> RunResult:
    assert tests
    deadline = time.monotonic() + seconds
    failure: RunResult | None = None
    for relative in tests:
        result = _run_one_test(source_root, copy_root, relative, deadline, tools_dir)
        if not execution_outcome(result.execution).completed:
            return result
        failure = _first_failure(failure, result)
    return _result_or_failure(result, failure)


@dataclass(frozen=True)
class _PytestEvidence:
    collected: tuple[str, ...]
    executed: tuple[str, ...]
    assertions: tuple[str, ...]


def _pytest_names(receipt: Mapping[str, object], key: str) -> tuple[str, ...]:
    values = receipt.get(key)
    if not isinstance(values, list) or not all(isinstance(value, str) for value in values):
        raise ValueError(f"invalid {key} in pytest evidence")
    if len(set(values)) != len(values):
        raise ValueError(f"duplicate {key} in pytest evidence")
    return tuple(sorted(values))


def _read_pytest_evidence(report: Path, returncode: int | None) -> _PytestEvidence:
    receipt = load_json(report.read_text(encoding="utf-8"))
    if not isinstance(receipt, dict):
        raise ValueError("invalid pytest evidence")
    errors = _pytest_names(receipt, "errors")
    if errors:
        raise ValueError("; ".join(errors[:3]))
    evidence = _PytestEvidence(
        _pytest_names(receipt, "collected"),
        _pytest_names(receipt, "executed"),
        _pytest_names(receipt, "assertions"),
    )
    if not evidence.executed:
        raise ValueError("pytest executed zero selected tests")
    if not set(evidence.assertions) <= set(evidence.executed) <= set(evidence.collected):
        raise ValueError("inconsistent collection and execution in pytest evidence")
    if returncode != int(bool(evidence.assertions)):
        raise ValueError(f"pytest exited {returncode} without a verified test outcome")
    return evidence


def _run_pytest(
    tests: tuple[str, ...],
    target: str,
    *,
    stage: str,
    session: _PytestSession,
) -> _PytestEvidence | None:
    copy_root = session.copy_root
    script = Path(__file__).resolve().with_name("pytest_mutation_run.py")
    report = copy_root.with_suffix(".pytest.json")
    result = run(
        [
            sys.executable, "-I", "-B", str(script), str(session.source_root),
            str(report), target, json.dumps(session.import_roots), *tests,
        ],
        cwd=copy_root, env=_environment(session.source_root, copy_root, session.tools_dir),
        limits=RunLimits(budget_seconds=session.seconds),
    )
    subject = f"python-mutation: pytest {stage} for {target}"
    return _pytest_result(result, report, subject, session.seconds, total_budget_cut=session.total_budget_cut)


def _pytest_result(
    result: RunResult, report: Path, subject: str, seconds: float, *, total_budget_cut: bool,
) -> _PytestEvidence | None:
    execution = execution_outcome(result.execution)
    if execution.budget:
        if total_budget_cut:
            return None
        raise GateError(f"{subject} timed out after {seconds:g} s")
    if not execution.completed:
        raise GateError(f"{subject} could not complete: {result.error or result.execution}")
    return _verify_pytest_report(result, report, subject)


def _verify_pytest_report(result: RunResult, report: Path, subject: str) -> _PytestEvidence:
    try:
        return _read_pytest_evidence(report, result.returncode)
    except (OSError, ValueError) as error:
        detail = result.stderr_text.strip() or result.stdout_text.strip()
        raise GateError(f"{subject} could not be verified: {error}\n{detail[-2000:]}") from error


class _SelectedSources:
    """Retain the exact bytes used to plan the measured functions and pytest cohorts."""

    def __init__(self) -> None:
        self.contents: dict[str, bytes] = {}

    def read(self, root: Path, relative: str) -> str:
        try:
            if relative not in self.contents:
                self.contents[relative] = (root / relative).read_bytes()
            return self.contents[relative].decode("utf-8").replace("\r\n", "\n").replace("\r", "\n")
        except (OSError, UnicodeDecodeError) as error:
            raise GateError(f"cannot read {relative}: {error}") from error


@dataclass(frozen=True)
class _Copies:
    directory: Path
    source: Path
    originals: dict[tuple[str, tuple[str, ...]], _PytestEvidence] = field(default_factory=dict)


def _copy_tree(source: Path, destination: Path) -> Path:
    shutil.copytree(
        source, destination,
        ignore=shutil.ignore_patterns(
            ".git", "__pycache__", "*.pyc", ".ruff_cache", ".pytest_cache"
        ),
    )
    return destination


def _fresh_copy(source: Path, work: Path, number: int) -> Path:
    return _copy_tree(source, work / f"copy-{number:04d}")


def _measurement_copies(
    root: Path,
    work: Path,
    spec: MutationSpec,
    start: float,
    *,
    selection: _MutationSelection,
) -> _Copies:
    source = root
    if spec.test_runner == "pytest" and any(selection.tests.values()) and _remaining(start, spec) > 0:
        source = _copy_tree(root, work / "original-source")
        for relative, original in selection.selected.items():
            if (source / relative).read_bytes() != original:
                raise GateError(f"python-mutation: selected source differs from snapshot: {relative}")
    return _Copies(work, source)


def _passed(result: RunResult) -> bool:
    return (
        execution_outcome(result.execution).completed
        and result.returncode == 0
    )


def _baseline_passed(
    function: python_lang.ShapeFunction, result: RunResult,
    allowance: float, mutant_seconds: int,
) -> bool:
    """Whether the baseline passed, was cut by the budget, or was an error."""
    if _passed(result):
        return True
    execution = execution_outcome(result.execution)
    if execution.error:
        raise GateError(
            f"python-mutation: the original tests for {function.identity} "
            f"could not run in the allowlisted mutation environment: "
            f"{result.error}"
        )
    if execution.budget and allowance < mutant_seconds:
        return False
    detail = result.stderr_text.strip() or result.stdout_text.strip()
    raise GateError(
        f"python-mutation: the original tests do not pass for "
        f"{function.identity} in the allowlisted mutation environment "
        f"within {allowance:g} s: {detail[-2000:]}"
    )


def _baseline(
    function: python_lang.ShapeFunction,
    tests: tuple[str, ...],
    copies: _Copies,
    number: int,
    *,
    session: _BaselineSession,
) -> bool | _PytestEvidence:
    spec = session.spec
    start = session.start
    remaining = _remaining(start, spec)
    if remaining <= 0:
        return False
    copy_root = _fresh_copy(copies.source, copies.directory, number)
    remaining = _remaining(start, spec)
    if remaining <= 0:
        return False
    allowance = min(spec.mutant_seconds, remaining)
    if spec.test_runner == "pytest":
        return _pytest_baseline(
                   function,
                   tests,
                   copy_root,
                   allowance,
                   session=session)
    result = _run_unittest(session.root, copy_root, tests, allowance, session.tools_dir)
    if not _baseline_passed(
        function, result, allowance, spec.mutant_seconds
    ):
        return False
    return _remaining(start, spec) > 0


def _pytest_baseline(
    function: python_lang.ShapeFunction,
    tests: tuple[str, ...],
    copy_root: Path,
    allowance: float,
    *,
    session: _BaselineSession,
) -> bool | _PytestEvidence:
    spec = session.spec
    evidence = _run_pytest(
        tests,
        function.path,
        stage="original tests",
        session=_PytestSession(
            source_root=session.root,
            copy_root=copy_root,
            seconds=allowance,
            tools_dir=session.tools_dir,
            total_budget_cut=allowance < spec.mutant_seconds,
            import_roots=spec.import_roots,
        ),
    )
    if evidence is None:
        return False
    if evidence.assertions:
        raise GateError(
            f"python-mutation: pytest original tests for {function.identity} failed: "
            + ", ".join(evidence.assertions[:3])
        )
    return evidence if _remaining(session.start, spec) > 0 else False


def _original_baseline(
    function: python_lang.ShapeFunction,
    tests: tuple[str, ...],
    copies: _Copies,
    numbers: list[int],
    *,
    session: _BaselineSession,
) -> bool | _PytestEvidence:
    if _remaining(session.start, session.spec) <= 0:
        return False
    key = (function.path, tests)
    if key in copies.originals:
        return copies.originals[key]
    baseline = _baseline(
                   function,
                   tests,
                   copies,
                   numbers[0],
                   session=session)
    numbers[0] += 1
    if isinstance(baseline, _PytestEvidence):
        copies.originals[key] = baseline
    return baseline


def _outcome(result: RunResult, function: python_lang.ShapeFunction) -> str:
    execution = execution_outcome(result.execution)
    if execution.budget:
        return "timed out"
    if execution.error:
        raise GateError(
            f"python-mutation: the mutant run for {function.identity} failed: "
            f"{result.error}"
        )
    return "survived" if result.returncode == 0 else "killed"


class _MutationRecord(TypedDict):
    subject: str
    file: str
    function: str
    operator: str
    line: int
    mutated: str
    outcome: str
    rule: str | None
    tests: list[str]


def _record(
    function: python_lang.ShapeFunction, mutation: _Mutation,
    tests: tuple[str, ...], outcome: str,
) -> _MutationRecord:
    return {
        "subject": function.identity,
        "file": function.path,
        "function": function.name,
        "operator": mutation.operator,
        "line": mutation.line,
        "mutated": mutation.mutated_line,
        "outcome": outcome,
        "rule": mutation.rule,
        "tests": list(tests),
    }


def _survived_finding(
    function: python_lang.ShapeFunction, mutation: _Mutation,
    tests: tuple[str, ...],
) -> Finding:
    subject = (
        f"python-mutation: {function.path}:{mutation.line} {function.name} "
        f"survives {mutation.operator} ({mutation.mutated_line}); tests run: "
        f"{', '.join(tests)}. Add a test that fails on this change, or fix the "
        "generation rule if the mutant cannot change behaviour."
    )
    measurement = _record(function, mutation, tests, "survived")
    measurement["rule"] = "SURVIVED"
    return Finding(
        subject, 1, function.identity, dict(measurement),
        (Location(function.path, function.start_line, function.end_line),),
    )


def _no_test_finding(function: python_lang.ShapeFunction) -> Finding:
    subject = (
        f"python-mutation: {function.path}:{function.start_line} "
        f"{function.name}: no test names it; tests run: none. Add a test that "
        "names the function or imports its module."
    )
    measurement = {
        "rule": "NO-TEST", "file": function.path, "function": function.name,
        "line": function.start_line, "outcome": "not generated",
        "tests": [],
    }
    return Finding(
        subject, 1, function.identity, dict(measurement),
        (Location(function.path, function.start_line, function.end_line),),
    )


def _over_budget_finding(
    function: python_lang.ShapeFunction, spec: MutationSpec,
) -> Finding:
    subject = (
        f"python-mutation: {function.path}:{function.start_line} "
        f"{function.name} over budget (run_seconds {spec.run_seconds:g}); the "
        "check stopped before its mutants finished"
    )
    measurement = {
        "rule": "OVER-BUDGET", "file": function.path, "function": function.name,
        "line": function.start_line, "outcome": "not finished",
        "tests": [],
    }
    return Finding(
        subject, 1, function.identity, dict(measurement),
        (Location(function.path, function.start_line, function.end_line),),
    )


def _remaining(start: float, spec: MutationSpec) -> float:
    return spec.run_seconds - (time.monotonic() - start)


def _suppressed_records(
    function: python_lang.ShapeFunction, mutations: list[_Mutation],
    tests: tuple[str, ...],
) -> list[_MutationRecord]:
    return [
        _record(function, mutation, tests, "not generated")
        for mutation in mutations if mutation.rule is not None
    ]


def _generated_mutations(mutations: list[_Mutation]) -> list[_Mutation]:
    return [mutation for mutation in mutations if mutation.rule is None]


def _not_run_records(
    function: python_lang.ShapeFunction, mutations: list[_Mutation],
    tests: tuple[str, ...],
) -> list[_MutationRecord]:
    return [
        _record(function, mutation, tests, "not run (over budget)")
        for mutation in mutations
    ]


def _run_mutant(
    function: python_lang.ShapeFunction,
    mutation: _Mutation,
    tests: tuple[str, ...],
    *,
    baseline: bool | _PytestEvidence = True,
    session: _MutationSession,
) -> tuple[str, bool]:
    spec = session.spec
    start = session.start
    if _remaining(start, spec) <= 0:
        return "not run (over budget)", True
    copy_root = _fresh_copy(session.copies.source, session.copies.directory, session.numbers[0])
    session.numbers[0] += 1
    (copy_root / function.path).write_text(
        mutation.mutated_source, encoding="utf-8"
    )
    remaining = _remaining(start, spec)
    if remaining <= 0:
        return "not run (over budget)", True
    allowance = min(spec.mutant_seconds, remaining)
    if spec.test_runner == "pytest":
        evidence = _run_pytest(
            tests,
            function.path,
            stage="mutant run",
            session=_PytestSession(
                source_root=session.root,
                copy_root=copy_root,
                seconds=allowance,
                tools_dir=session.tools_dir,
                total_budget_cut=allowance < spec.mutant_seconds,
                import_roots=spec.import_roots,
            ),
        )
        outcome = _pytest_outcome(function, baseline=baseline, evidence=evidence)
    else:
        result = _run_unittest(session.root, copy_root, tests, allowance, session.tools_dir)
        outcome = _outcome(result, function)
    over_budget = (
        outcome == "timed out" and allowance < spec.mutant_seconds
    )
    return outcome, over_budget or _remaining(start, spec) <= 0


def _pytest_outcome(
    function: python_lang.ShapeFunction, *, baseline: bool | _PytestEvidence,
    evidence: _PytestEvidence | None,
) -> str:
    assert isinstance(baseline, _PytestEvidence)
    if evidence is None:
        return "timed out"
    if (evidence.collected, evidence.executed) != (baseline.collected, baseline.executed):
        raise GateError(
            f"python-mutation: pytest mutant run for {function.identity} "
            "collected or executed different tests from the original"
        )
    return "killed" if evidence.assertions else "survived"


@dataclass(frozen=True, kw_only=True)
class _FallbackCohorts:
    baseline: bool | _PytestEvidence
    fallback: tuple[str, ...]


@dataclass(frozen=True, kw_only=True)
class _GeneratedMutations:
    mutations: list[_Mutation]
    records: list[_MutationRecord]


def _run_with_fallback(
    function: python_lang.ShapeFunction,
    mutation: _Mutation,
    tests: tuple[str, ...],
    *,
    session: _MutationSession,
    cohorts: _FallbackCohorts,
) -> tuple[tuple[str, ...], str, bool]:
    fallback = cohorts.fallback
    outcome, over_budget = _run_mutant(
        function,
        mutation,
        tests,
        baseline=cohorts.baseline,
        session=session,
    )
    if over_budget or outcome != "survived" or not fallback:
        return tests, outcome, over_budget
    original = _original_baseline(
        function,
        fallback,
        session.copies,
        session.numbers,
        session=_BaselineSession(
            root=session.root, spec=session.spec, start=session.start, tools_dir=session.tools_dir
        ),
    )
    if not original:
        return tests, outcome, True
    outcome, over_budget = _run_mutant(
        function,
        mutation,
        fallback,
        baseline=original,
        session=session,
    )
    return fallback, outcome, over_budget


@dataclass(frozen=True, kw_only=True)
class _MutantCohorts:
    baseline: bool | _PytestEvidence = True
    fallback: tuple[str, ...] = ()


_DEFAULT_MUTANT_COHORTS = _MutantCohorts()


@dataclass(frozen=True, kw_only=True)
class _SelectionCohort:
    tests: tuple[str, ...]
    preferred: tuple[str, ...] = ()


def _run_generated(
    function: python_lang.ShapeFunction,
    tests: tuple[str, ...],
    *,
    session: _MutationSession,
    cohorts: _MutantCohorts = _DEFAULT_MUTANT_COHORTS,
    output: _GeneratedMutations,
) -> tuple[list[_MutationRecord], list[Finding], bool]:
    mutations = output.mutations
    records = output.records
    findings: list[Finding] = []
    for position, mutation in enumerate(mutations):
        if _remaining(session.start, session.spec) <= 0:
            records.extend(
                _not_run_records(function, mutations[position:], tests)
            )
            return records, findings, False
        tested, outcome, over_budget = _run_with_fallback(
            function,
            mutation,
            tests,
            session=session,
            cohorts=_FallbackCohorts(baseline=cohorts.baseline, fallback=cohorts.fallback),
        )
        records.append(_record(function, mutation, tested, outcome))
        if over_budget:
            records.extend(
                _not_run_records(function, mutations[position + 1:], tests)
            )
            return records, findings, False
        if outcome == "survived":
            findings.append(_survived_finding(function, mutation, tested))
    return records, findings, True


def _run_function(
    function: python_lang.ShapeFunction,
    source: str,
    *,
    session: _MutationSession,
    cohort: _SelectionCohort,
) -> tuple[list[_MutationRecord], list[Finding], bool]:
    spec = session.spec
    start = session.start
    if _remaining(start, spec) <= 0:
        return [], [], False
    mutations = _mutations(
        function.node, source, spec.function_mutants, function.path
    )
    initial = cohort.preferred or cohort.tests
    records = _suppressed_records(function, mutations, initial)
    generated = _generated_mutations(mutations)
    if _remaining(start, spec) <= 0:
        return records + _not_run_records(function, generated, initial), [], False
    baseline = _original_baseline(
        function,
        initial,
        session.copies,
        session.numbers,
        session=_BaselineSession(root=session.root, spec=spec, start=start, tools_dir=session.tools_dir),
    )
    if not baseline:
        return records + _not_run_records(function, generated, initial), [], False
    return _run_generated(
        function,
        initial,
        session=session,
        cohorts=_MutantCohorts(baseline=baseline, fallback=cohort.tests if cohort.preferred else ()),
        output=_GeneratedMutations(mutations=generated, records=records),
    )


def _source_for(
    root: Path, relative: str, sources: dict[str, str], *, snapshot: Path,
) -> str:
    source = sources.get(relative)
    if source is None:
        if snapshot != root and (snapshot / relative).read_bytes() != (root / relative).read_bytes():
            raise GateError(f"python-mutation: measured source changed while copying {relative}")
        source = read_utf8(snapshot, relative)
        sources[relative] = source
    return source


def _unfinished_after_cleanup(
    functions: list[python_lang.ShapeFunction],
    unfinished: list[python_lang.ShapeFunction],
    start: float, spec: MutationSpec,
) -> list[python_lang.ShapeFunction]:
    """The unfinished functions, adding the last when the final cleanup overran."""
    if unfinished:
        return unfinished
    if not functions:
        return unfinished
    if _remaining(start, spec) > 0:
        return unfinished
    return [*unfinished, functions[-1]]


def _measure(
    context: AdapterContext,
    spec: MutationSpec,
    start: float,
    *,
    selection: _MutationInputs,
) -> tuple[list[_MutationRecord], list[Finding], list[python_lang.ShapeFunction]]:
    functions = selection.functions
    records: list[_MutationRecord] = []
    findings: list[Finding] = []
    unfinished: list[python_lang.ShapeFunction] = []
    sources: dict[str, str] = {}
    tools_dir = tool_cache_dir().resolve()
    with tempfile.TemporaryDirectory(prefix="qg-mutation-") as temporary:
        copies = _measurement_copies(
            context.root,
            Path(temporary),
            spec,
            start,
            selection=_MutationSelection(tests=selection.tests, selected=selection.selected),
        )
        numbers = [0]
        for index, function in enumerate(functions):
            if _remaining(start, spec) <= 0:
                unfinished.extend(functions[index:])
                break
            function_tests = selection.tests[function.identity]
            if not function_tests:
                findings.append(_no_test_finding(function))
                continue
            source = _source_for(context.root, function.path, sources, snapshot=copies.source)
            related, survived, finished = _run_function(
                function,
                source,
                session=_MutationSession(
                    spec=spec,
                    start=start,
                    root=context.root,
                    copies=copies,
                    numbers=numbers,
                    tools_dir=tools_dir,
                ),
                cohort=_SelectionCohort(
                    tests=function_tests, preferred=selection.preferred.get(function.identity, ())
                ),
            )
            records.extend(related)
            findings.extend(survived)
            if not finished:
                unfinished.extend(functions[index:])
                break
    return records, findings, _unfinished_after_cleanup(
        functions, unfinished, start, spec
    )


def _mutation_result(
    context: AdapterContext,
    check: CheckDef,
    start: float,
    *,
    measurement: _MutationSummary,
) -> CheckResult:
    ratchet, failure = evaluate_ratchet(
        measurement.findings, [], check, context.prefix, measurement.measured
    )
    if ratchet is None:
        assert failure is not None
        result = ratchet_result(check, start, failure, evidence=RatchetEvidence(reason=failure))
    else:
        if ratchet.satisfied:
            print(
                f"{context.prefix}: {len(measurement.functions)} functions measured, "
                f"{len(measurement.records)} mutants",
                flush=True,
            )
        result = ratchet_result(
            check,
            start,
            ratchet.outcome,
            evidence=RatchetEvidence(ratchet=ratchet, measurement={
                "functions": len(measurement.functions),
                "mutants": measurement.records,
                "test_files": measurement.test_files,
                "base": measurement.base.measurement(),
            }),
        )
    spec = check.spec
    assert isinstance(spec, MutationSpec)
    result.budget_seconds = spec.run_seconds
    return result


def run_python_mutation(context: AdapterContext) -> CheckResult:
    """Generate mutants for changed functions and measure whether matching tests kill them."""
    check = context.check
    original_spec = check.spec
    assert isinstance(original_spec, MutationSpec)
    start = time.monotonic()
    try:
        base = diff_base(
            context.root, original_spec.base, resolved=context.base_override
        )
        mark_step("python-mutation selection")
        is_pytest = original_spec.test_runner == "pytest"
        selected = _SelectedSources()
        read_source = selected.read
        functions = _changed_functions(context, original_spec, base, read_source=read_source)
        test_files = _pytest_test_file_paths(context) if is_pytest else _test_file_paths(context)
        imports = module_graph.PythonImports.from_repository(context.root, context.config.python_import_roots)
        module_names = imports.identities(context.inventory_files)
        tests = _tests_by_function(
            context.root, functions, test_files, module_names, read_source=read_source,
        )
        preferred = (
            _preferred_pytest_tests(functions, tests, context.root, module_names, read_source=read_source)
            if is_pytest else {}
        )
        mark_step("python-mutation execution")
        spec = replace(original_spec, import_roots=context.config.python_import_roots)
        records, findings, unfinished = _measure(
            context,
            spec,
            start,
            selection=_MutationInputs(
                functions=functions, tests=tests, preferred=preferred, selected=selected.contents
            ),
        )
        findings.extend(
            _over_budget_finding(function, original_spec)
            for function in unfinished
        )
    except (GateError, OSError, ValueError) as error:
        result = ratchet_error(check, start, context.prefix, error)
        result.configuration_error = True
        result.budget_seconds = original_spec.run_seconds
        return result
    mark_step("python-mutation rules")
    measured = Domain.of_files(
        sorted({function.path for function in functions}),
        "the measured production files",
    )
    return _mutation_result(
        context,
        check,
        start,
        measurement=_MutationSummary(
            functions=functions,
            records=records,
            test_files=test_files,
            base=base,
            measured=measured,
            findings=findings,
        ),
    )
