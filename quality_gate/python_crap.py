"""Python CRAP measurement: ast complexity joined with coverage line data.

Cyclomatic complexity starts at one, then adds the table counter's
result for each matching construct. The walk includes nested function
and lambda bodies in the enclosing function's score. Counters for
selections from named tables also receive the scope's boolean-keyed
tables.
"""
from __future__ import annotations

import ast
import sys
from collections.abc import Callable, Iterable, Iterator, Sequence
from dataclasses import dataclass, replace
from functools import partial
from pathlib import Path
from typing import Protocol

from . import crap, impact_anchor, policy
from .adapter_core import AdapterContext, AdapterDescriptor, adapter_selection, deferred_measurement
from .coverage_tool import CoverageMode, coverage_config_data, import_coverage
from .files import MeasurementUnavailableError, format_class_names, git, split_nul
from .gate_result import (
    MAP_CRAP_FIELDS,
    CheckResult,
    CoverageEvidence,
    CrapRecord,
    RatchetEvidence,
    finish_crap_ratchet,
    ratchet_error,
    ratchet_result,
    tail_diagnostics,
)
from .policy import CheckDef, GateError, ParsedSpec, UnsupportedError
from .runner import Diagnostics, mark_step


@dataclass(frozen=True)
class _PythonCrapSpec:
    requires: str
    branch: bool = False


def _parse_spec(
    raw: dict[str, object], root: Path, path: Path, full_key: str
) -> ParsedSpec:
    """Validate the Python suite dependency, threshold and optional score baseline."""
    mode = (
        policy.string(raw, "coverage", path, f"{full_key}.coverage")
        if "coverage" in raw else CoverageMode.STATEMENT
    )
    if mode not in (CoverageMode.STATEMENT, CoverageMode.BRANCH):
        raise policy.config_error(path, f"{full_key}.coverage", "'statement' or 'branch'", repr(mode))
    branch = mode == CoverageMode.BRANCH
    return crap.crap_spec(
        raw, root, path, full_key,
        metric=crap.CrapMetric(
            spec_type=lambda requires: _PythonCrapSpec(requires, branch),
            version="python-branches/1" if branch else "python-lines/1",
        ),
    )


@dataclass(frozen=True)
class _MeasuredFunction:
    identity: str
    path: str
    name: str
    node: ast.AST
    start_line: int
    end_line: int
    cc: int
    lines: tuple[int, ...] | None = None

    @classmethod
    def from_node(
        cls,
        node: ast.FunctionDef | ast.AsyncFunctionDef,
        path: str,
        prefix: str,
        module_tables: dict[str, int] | None = None,
    ) -> _MeasuredFunction:
        identity = function_identity(node, prefix)
        return cls(
            identity=f"{path}:{identity}",
            path=path,
            name=identity,
            node=node,
            start_line=start_line(node),
            end_line=node.end_lineno or node.lineno,
            cc=_function_complexity(node, module_tables),
        )


@dataclass
class _CrapMeasurement:
    findings: list[crap.Finding]
    failures: list[str]
    excluded_lines: dict[str, tuple[int, ...]] | None
    partial_report: dict[str, object] | None = None


_REPORTING = crap.Reporting("statements", "executed", "no coverage statements in the measured span")


def _bool_operands(node: ast.BoolOp) -> int:
    return max(0, len(node.values) - 1)


def _comprehension(node: ast.comprehension) -> int:
    return 1 + len(node.ifs)


_CALLED_NAME_FIELDS = {ast.Name: "id", ast.Attribute: "attr"}


def called_name(node: ast.Call) -> str | None:
    """Extract the final identifier from a direct call expression or return no name."""
    field = _CALLED_NAME_FIELDS.get(type(node.func))
    return getattr(node.func, field) if field is not None else None


def literal_flags(node: ast.AST) -> tuple[bool, bool]:
    """Whether a node is a constant, and whether it is a repeatable literal."""
    if isinstance(node, (ast.Tuple, ast.List)):
        return False, True
    if isinstance(node, ast.Constant):
        return True, isinstance(node.value, str)
    if (
        isinstance(node, ast.UnaryOp)
        and isinstance(node.op, (ast.UAdd, ast.USub))
    ):
        constant, _sequence = literal_flags(node.operand)
        return constant, False
    return False, False


def _display_elements(node: ast.AST) -> int:
    if not isinstance(node, (ast.Tuple, ast.List)):
        return 0
    total = 0
    pending = [node]
    while pending:
        display = pending.pop()
        for element in display.elts:
            if isinstance(element, ast.Starred) and isinstance(
                element.value, (ast.Tuple, ast.List)
            ):
                pending.append(element.value)
            else:
                total += 1
    return max(0, total - 1)


def _any_all_operands(node: ast.Call) -> int:
    if (
        called_name(node) in ("any", "all")
        and (len(node.args), len(node.keywords)) == (1, 0)
    ):
        return _display_elements(node.args[0])
    return 0


def _display_selection(node: ast.Subscript) -> int:
    constant, _sequence = literal_flags(node.slice)
    if constant:
        return 0
    if isinstance(node.value, ast.Dict):
        positions = _tuple_boolean_positions(node.value)
        if positions is not None:
            return positions
        return max(0, len(node.value.keys) - 1)
    return _display_elements(node.value)


def _getattr_default(node: ast.Call) -> int:
    return int(
        called_name(node) == "getattr"
        and len(node.args) == 3
    )


def _dict_get(node: ast.Call) -> int:
    display = node.func.value if isinstance(node.func, ast.Attribute) else None
    if not isinstance(display, ast.Dict) or called_name(node) != "get":
        return 0
    positions = _tuple_boolean_positions(display)
    keys = (
        positions
        if positions is not None
        else max(0, len(display.keys) - 1)
    )
    return keys + int(len(node.args) >= 2)


def _boolean_key(node: ast.AST | None) -> bool:
    if isinstance(node, ast.Constant):
        return isinstance(node.value, bool)
    if isinstance(node, ast.Tuple) and node.elts:
        return all(
            isinstance(element, ast.Constant)
            and isinstance(element.value, bool)
            for element in node.elts
        )
    return False


def _boolean_keys(node: ast.AST) -> int | None:
    if not isinstance(node, ast.Dict) or not node.keys:
        return None
    for key in node.keys:
        if key is None or not _boolean_key(key):
            return None
    return len(node.keys)


def _tuple_width(keys: Sequence[ast.expr | None]) -> int | None:
    width: int | None = None
    for key in keys:
        elts = key.elts if isinstance(key, ast.Tuple) else None
        if not elts:
            return None
        if width not in (None, len(elts)):
            return None
        width = len(elts)
    return width


def _boolean_positions(
    keys: Sequence[ast.expr | None], width: int
) -> int:
    count = 0
    for index in range(width):
        if all(
            isinstance(element := key.elts[index], ast.Constant)
            and isinstance(element.value, bool)
            for key in keys
            if isinstance(key, ast.Tuple)
        ):
            count += 1
    return count


def _tuple_boolean_positions(node: ast.Dict) -> int | None:
    """Boolean positions in tuple keys of one length, or None if not tuples."""
    keys = node.keys
    width = _tuple_width(keys)
    if width is None or all(_boolean_key(key) for key in keys):
        return None
    return _boolean_positions(keys, width)


def _table_selection_count(node: ast.AST) -> int | None:
    """The selection count that keeps the existing keys-minus-one arithmetic."""
    keys = _boolean_keys(node)
    if keys is not None:
        return keys
    if not isinstance(node, ast.Dict):
        return None
    positions = _tuple_boolean_positions(node)
    return positions + 1 if positions else None


def _assignment_targets(statement: ast.AST) -> list[ast.Name]:
    if isinstance(statement, ast.Assign):
        return [
            target for target in statement.targets
            if isinstance(target, ast.Name)
        ]
    if (
        isinstance(statement, ast.AnnAssign)
        and isinstance(statement.target, ast.Name)
    ):
        return [statement.target]
    return []


def _record_boolean_table(
    statement: ast.Assign | ast.AnnAssign,
    tables: dict[str, int],
    valid: set[int],
    invalid: set[str],
) -> None:
    keys = (
        _table_selection_count(statement.value)
        if statement.value is not None else None
    )
    for target in _assignment_targets(statement):
        if keys is None:
            invalid.add(target.id)
        else:
            valid.add(id(target))
            tables[target.id] = max(tables.get(target.id, 0), keys)


_SCOPES = (
    ast.FunctionDef,
    ast.AsyncFunctionDef,
    ast.Lambda,
    ast.ClassDef,
    ast.ListComp,
    ast.SetComp,
    ast.DictComp,
    ast.GeneratorExp,
)


def _scope_walk(node: ast.AST) -> Iterator[ast.AST]:
    """A node and its own scope, without a nested function, class or comprehension."""
    yield node
    if isinstance(node, _SCOPES):
        return
    for child in ast.iter_child_nodes(node):
        yield from _scope_walk(child)


def _collect_boolean_tables(
    node: ast.AST,
    tables: dict[str, int],
    valid: set[int],
    invalid: set[str],
    walk: Callable[[ast.AST], Iterator[ast.AST]],
) -> None:
    for child in walk(node):
        if isinstance(child, (ast.Assign, ast.AnnAssign)):
            _record_boolean_table(child, tables, valid, invalid)


def _record_rebindings(
    node: ast.AST, valid: set[int], invalid: set[str], walk: Callable[[ast.AST], Iterator[ast.AST]]
) -> None:
    for child in walk(node):
        if (
            isinstance(child, ast.Name)
            and isinstance(child.ctx, ast.Store)
            and id(child) not in valid
        ):
            invalid.add(child.id)


def _boolean_tables(
    source: ast.AST | Sequence[ast.AST], *, scoped: bool = False
) -> dict[str, int]:
    """The names bound in one scope to a dict display keyed by booleans."""
    roots = [source] if isinstance(source, ast.AST) else source
    walk = _scope_walk if scoped else ast.walk
    tables: dict[str, int] = {}
    valid: set[int] = set()
    invalid: set[str] = set()
    for root in roots:
        _collect_boolean_tables(root, tables, valid, invalid, walk)
        _record_rebindings(root, valid, invalid, walk)
    return {
        name: count
        for name, count in tables.items()
        if name not in invalid
    }


def _named_receiver(display: ast.AST, tables: dict[str, int]) -> int:
    if not isinstance(display, ast.Name):
        return -1
    return tables.get(display.id, -1)


def _named_selection(node: ast.Subscript, tables: dict[str, int]) -> int:
    keys = _named_receiver(node.value, tables)
    if keys < 0 or literal_flags(node.slice)[0]:
        return 0
    return max(0, keys - 1)


def _named_get(node: ast.Call, tables: dict[str, int]) -> int:
    if (
        not isinstance(node.func, ast.Attribute)
        or node.func.attr != "get"
        or not node.args
    ):
        return 0
    keys = _named_receiver(node.func.value, tables)
    if keys < 0 or literal_flags(node.args[0])[0]:
        return 0
    return max(0, keys - 1) + int(len(node.args) >= 2)


_LOOP_CALL_COUNTS = {
    "map": 1,
    "filter": 2,
    "filterfalse": 2,
    "dropwhile": 2,
    "takewhile": 2,
}


def _loop_call(node: ast.Call) -> int:
    return _LOOP_CALL_COUNTS.get(called_name(node) or "", 0)


def _next_default(node: ast.Call) -> int:
    return int((called_name(node), len(node.args)) == ("next", 2))


def _repetition(node: ast.BinOp) -> int:
    if not isinstance(node.op, ast.Mult):
        return 0
    left_constant, left_sequence = literal_flags(node.left)
    right_constant, right_sequence = literal_flags(node.right)
    return min(
        1,
        int(left_sequence and not right_constant)
        + int(right_sequence and not left_constant),
    )


def _irrefutable(pattern: ast.AST) -> bool:
    if isinstance(pattern, ast.MatchAs):
        return pattern.pattern is None or _irrefutable(pattern.pattern)
    if isinstance(pattern, ast.MatchOr):
        return any(_irrefutable(item) for item in pattern.patterns)
    return False


def _match_case(node: ast.match_case) -> int:
    if node.guard is None and _irrefutable(node.pattern):
        return 0
    return 1


def _counter[Node: ast.AST, *Arguments](
    kind: type[Node], count: Callable[[Node, *Arguments], int],
) -> Callable[[ast.AST, *Arguments], int]:
    def measure(node: ast.AST, *args: *Arguments) -> int:
        return count(node, *args) if isinstance(node, kind) else 0

    return measure


CC_RULES = (
    _counter(ast.If, lambda node: 1),
    _counter(ast.IfExp, lambda node: 1),
    _counter(ast.For, lambda node: 1),
    _counter(ast.AsyncFor, lambda node: 1),
    _counter(ast.While, lambda node: 1),
    _counter(ast.comprehension, _comprehension),
    _counter(ast.ExceptHandler, lambda node: 1),
    _counter(ast.match_case, _match_case),
    _counter(ast.BoolOp, _bool_operands),
    _counter(ast.Call, _any_all_operands),
    _counter(ast.Call, _getattr_default),
    _counter(ast.Call, _dict_get),
    _counter(ast.Call, _loop_call),
    _counter(ast.Call, _next_default),
    _counter(ast.Subscript, _display_selection),
    _counter(ast.BinOp, _repetition),
)

_BOUND_RULES = (
    _counter(ast.Subscript, _named_selection),
    _counter(ast.Call, _named_get),
)


def _count_rules(nodes: Iterable[ast.AST], tables: dict[str, int]) -> int:
    total = 1
    for child in nodes:
        total += sum(counter(child) for counter in CC_RULES)
        total += sum(counter(child, tables) for counter in _BOUND_RULES)
    return total


def cyclomatic_complexity(
    node: ast.AST, tables: dict[str, int] | None = None
) -> int:
    """Score the decisions in a Python definition using the available binding evidence."""
    if tables is None:
        tables = _boolean_tables(node)
    return _count_rules(ast.walk(node), tables)


def _decorator_name(node: ast.AST) -> str | None:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return node.attr
    return None


def _imported_from(
    statement: ast.ImportFrom, modules: tuple[str, ...], name: str
) -> set[str]:
    if statement.module not in modules:
        return set()
    return {
        alias.asname or alias.name
        for alias in statement.names
        if alias.name == name
    }


def _imported_modules(
    statement: ast.Import, names: tuple[str, ...]
) -> set[str]:
    return {
        alias.asname or alias.name
        for alias in statement.names
        if alias.name in names
    }


def _typing_overload(tree: ast.Module) -> tuple[set[str], set[str]]:
    """The names bound to overload and the module aliases of typing."""
    names: set[str] = set()
    modules: set[str] = set()
    for statement in tree.body:
        if isinstance(statement, ast.ImportFrom):
            names.update(
                _imported_from(
                    statement, ("typing", "typing_extensions"), "overload"
                )
            )
        elif isinstance(statement, ast.Import):
            modules.update(
                _imported_modules(
                    statement, ("typing", "typing_extensions")
                )
            )
    return names, modules


def _overload_decorator(
    decorator: ast.AST, names: set[str], modules: set[str]
) -> bool:
    if isinstance(decorator, ast.Name):
        return decorator.id in names
    return (
        isinstance(decorator, ast.Attribute)
        and decorator.attr == "overload"
        and isinstance(decorator.value, ast.Name)
        and decorator.value.id in modules
    )


def _ellipsis_body(node: ast.FunctionDef | ast.AsyncFunctionDef) -> bool:
    return (
        len(node.body) == 1
        and isinstance(node.body[0], ast.Expr)
        and isinstance(node.body[0].value, ast.Constant)
        and node.body[0].value.value is Ellipsis
    )


def _is_overload(
    node: ast.FunctionDef | ast.AsyncFunctionDef,
    names: set[str],
    modules: set[str],
) -> bool:
    return _ellipsis_body(node) and any(
        _overload_decorator(decorator, names, modules)
        for decorator in node.decorator_list
    )


def function_identity(
    node: ast.FunctionDef | ast.AsyncFunctionDef, prefix: str
) -> str:
    """Build a stable callable identity including its lexical owner and accessor role."""
    for decorator in node.decorator_list:
        if (
            isinstance(decorator, ast.Attribute)
            and decorator.attr in ("setter", "deleter")
        ):
            base = _decorator_name(decorator.value) or node.name
            return f"{prefix}{base}.{decorator.attr}"
    return f"{prefix}{node.name}"


def start_line(
    node: ast.FunctionDef | ast.AsyncFunctionDef,
) -> int:
    """Include decorators when locating the beginning of a Python definition."""
    if node.decorator_list:
        return node.decorator_list[0].lineno
    return node.lineno


def _function_complexity(
    node: ast.FunctionDef | ast.AsyncFunctionDef,
    module_tables: dict[str, int] | None = None,
) -> int:
    """Count the executable body of a function.

    Defaults, decorators and annotations run at definition time and belong
    to the enclosing owner.
    """
    tables = _boolean_tables(node.body)
    for name, count in _boolean_tables(node.body, scoped=True).items():
        tables[name] = max(tables.get(name, 0), count)
    if module_tables:
        for name, count in module_tables.items():
            tables[name] = max(tables.get(name, 0), count)
    return cyclomatic_complexity(
        ast.Module(body=node.body, type_ignores=[]), tables
    )


@dataclass(frozen=True, kw_only=True)
class _TypingBindings:
    overload_names: set[str]
    typing_modules: set[str]
    module_tables: dict[str, int]


@dataclass(frozen=True, kw_only=True)
class _CrapInputs:
    selected: list[str]
    evidence_path: Path | None
    settings: str | None
    branch: bool = False


@dataclass(frozen=True, kw_only=True)
class _CrapStatus:
    check: CheckDef
    start: float
    prefix: str


def _collect_functions(
    nodes: Sequence[ast.AST],
    prefix: str,
    path: str,
    found: list[_MeasuredFunction],
    *,
    bindings: _TypingBindings,
) -> None:
    for node in nodes:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            if _is_overload(node, bindings.overload_names, bindings.typing_modules):
                continue
            found.append(_MeasuredFunction.from_node(
                node, path, prefix, bindings.module_tables
            ))
            continue
        if isinstance(node, ast.ClassDef):
            _collect_functions(
                node.body,
                f"{prefix}{node.name}.",
                path,
                found,
                bindings=bindings,
            )
            continue
        for child in ast.iter_child_nodes(node):
            _collect_functions(
                [child],
                prefix,
                path,
                found,
                bindings=bindings,
            )


def _argument_defaults(arguments: ast.arguments) -> list[ast.AST]:
    return [
        default
        for default in [*arguments.defaults, *arguments.kw_defaults]
        if default is not None
    ]


def _argument_annotations(arguments: ast.arguments) -> list[ast.AST]:
    annotations: list[ast.AST] = []
    for argument in [
        *arguments.posonlyargs,
        *arguments.args,
        *arguments.kwonlyargs,
        arguments.vararg,
        arguments.kwarg,
    ]:
        if argument is not None and argument.annotation is not None:
            annotations.append(argument.annotation)
    return annotations


def _outside_children(node: ast.AST) -> list[ast.AST]:
    if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
        children: list[ast.AST] = [*node.decorator_list]
        children.extend(_argument_defaults(node.args))
        children.extend(_argument_annotations(node.args))
        if node.returns is not None:
            children.append(node.returns)
        return children
    if isinstance(node, ast.Lambda):
        return _argument_defaults(node.args)
    if isinstance(node, ast.ClassDef):
        return [
            *node.decorator_list,
            *node.bases,
            *node.keywords,
            *node.body,
        ]
    return list(ast.iter_child_nodes(node))


def is_docstring(node: ast.AST) -> bool:
    """Recognize a standalone string expression used as a Python docstring."""
    return (
        isinstance(node, ast.Expr)
        and isinstance(node.value, ast.Constant)
        and isinstance(node.value.value, str)
    )


def _walk_outside(node: ast.AST) -> Iterator[ast.AST]:
    if is_docstring(node):
        return
    yield node
    for child in _outside_children(node):
        yield from _walk_outside(child)


def _outside_nodes(tree: ast.Module) -> list[ast.AST]:
    nodes: list[ast.AST] = []
    for statement in tree.body:
        nodes.extend(_walk_outside(statement))
    return nodes


def _node_lines(nodes: list[ast.AST]) -> list[int]:
    lines: set[int] = set()
    for node in nodes:
        line: object = vars(node).get("lineno")
        if isinstance(line, int) and line > 0:
            lines.add(line)
    return sorted(lines)


def _last_end_line(nodes: list[ast.AST], default: int) -> int:
    ends: list[int] = []
    for node in nodes:
        node_end: object = vars(node).get("end_lineno")
        if isinstance(node_end, int):
            ends.append(node_end)
    if not ends:
        return default
    return max(ends)


def _module_subject(
    tree: ast.Module, relative: str, module_tables: dict[str, int]
) -> _MeasuredFunction | None:
    nodes = _outside_nodes(tree)
    lines = _node_lines(nodes)
    if not lines:
        return None
    end = _last_end_line(nodes, lines[-1])
    return _MeasuredFunction(
        identity=f"{relative}:<module>",
        path=relative,
        name="<module>",
        node=tree,
        start_line=lines[0],
        end_line=end,
        cc=_count_rules(nodes, module_tables),
        lines=tuple(lines),
    )


def _lambda_lines(node: ast.Lambda) -> tuple[int, ...]:
    """Measure a lambda on its own body lines.

    The declaration line runs at module import. The body runs when called.
    """
    return tuple(
        line
        for line in _node_lines(list(ast.walk(node.body)))
        if line > node.lineno
    )


def _lambda_subject(
    node: ast.Lambda, relative: str, module_tables: dict[str, int]
) -> _MeasuredFunction | None:
    tables = _boolean_tables(node)
    for name, count in module_tables.items():
        tables[name] = max(tables.get(name, 0), count)
    cc = cyclomatic_complexity(node, tables)
    if cc == 1:
        return None
    return _MeasuredFunction(
        identity=f"{relative}:<lambda@{node.lineno}>",
        path=relative,
        name=f"<lambda@{node.lineno}>",
        node=node,
        start_line=node.lineno,
        end_line=node.end_lineno or node.lineno,
        cc=cc,
        lines=_lambda_lines(node),
    )


def _lambda_subjects(
    tree: ast.Module, relative: str, module_tables: dict[str, int]
) -> list[_MeasuredFunction]:
    found: list[_MeasuredFunction] = []
    for node in _outside_nodes(tree):
        if isinstance(node, ast.Lambda):
            subject = _lambda_subject(
                node, relative, module_tables
            )
            if subject is not None:
                found.append(subject)
    return found


def _collect_all_functions(
    relative: str, source: str
) -> list[_MeasuredFunction]:
    tree = ast.parse(source, filename=relative)
    overload_names, typing_modules = _typing_overload(tree)
    module_tables = _boolean_tables(tree.body, scoped=True)
    found: list[_MeasuredFunction] = []
    _collect_functions(
        [tree],
        "",
        relative,
        found,
        bindings=_TypingBindings(
            overload_names=overload_names, typing_modules=typing_modules, module_tables=module_tables
        ),
    )
    found.extend(_lambda_subjects(tree, relative, module_tables))
    module = _module_subject(tree, relative, module_tables)
    if module is not None:
        found.append(module)
    return sorted(found, key=lambda item: (item.start_line, item.identity))


def _duplicate_failures(functions: list[_MeasuredFunction]) -> list[str]:
    first_seen: dict[str, _MeasuredFunction] = {}
    failures: list[str] = []
    for function in functions:
        first = first_seen.get(function.identity)
        if first is None:
            first_seen[function.identity] = function
            continue
        failures.append(
            f"duplicate function identity {function.identity!r} at "
            f"{function.path}:{first.start_line} and "
            f"{function.path}:{function.start_line}"
        )
    return failures


def _lines_in(values: list[int], allowed: set[int]) -> list[int]:
    return [line for line in values if line in allowed]


def _lines_between(
    values: list[int], start: int, end: int
) -> list[int]:
    return [line for line in values if start <= line <= end]


def _executed_count(lines: list[int], missing: list[int]) -> int:
    missing_set = set(missing)
    return sum(1 for line in lines if line not in missing_set)


def _coverage_measurement(
    function: _MeasuredFunction,
    points: int,
    excluded_lines: list[int],
    hits: int,
    reporting: crap.Reporting = _REPORTING,
) -> crap.Measurement:
    return crap.Measurement(
        function.identity, function.path, function.start_line, function.end_line,
        function.cc, points, hits, reporting, {"excluded_lines": sorted(excluded_lines)},
    )


def _measure_lambda(
    function: _MeasuredFunction,
    excluded: list[int],
    executed_lines: list[int],
) -> crap.Measurement:
    lines = list(function.lines or ())
    if not lines:
        return _coverage_measurement(
            function, 0, [], 0, replace(
                _REPORTING,
                zero_points_reason="lambda body shares the declaration line; put the body on its own line",
            ),
        )
    excluded_lines = _lines_in(excluded, set(lines))
    missing = [line for line in lines if line not in executed_lines]
    executed = _executed_count(lines, missing)
    return _coverage_measurement(function, len(lines), excluded_lines, executed)


@dataclass(frozen=True)
class _FileCoverage:
    statements: list[int]
    excluded: list[int]
    missing: list[int]
    executed: list[int]
    branches: dict[int, tuple[int, int]] | None


def _measure_one(function: _MeasuredFunction, file: _FileCoverage) -> crap.Measurement:
    """Measure whether the tests exercised the function body.

    The definition and decorator lines run during import. Only the body's
    statements count toward coverage of the function.
    """
    if isinstance(function.node, ast.Lambda):
        measured = _measure_lambda(function, file.excluded, file.executed)
        return _with_branches(measured, function.lines or (), file.branches)
    if function.lines is not None:
        owned = set(function.lines)
        lines = _lines_in(file.statements, owned)
        excluded_lines = _lines_in(file.excluded, owned)
    else:
        assert isinstance(
            function.node, (ast.FunctionDef, ast.AsyncFunctionDef)
        )
        if function.node.body[0].lineno == function.node.lineno:
            return _coverage_measurement(
                function, 0, [], 0, replace(
                    _REPORTING, zero_points_reason="body shares the def line; put the body on its own line",
                ),
            )
        body_start = function.node.body[0].lineno
        lines = _lines_between(file.statements, body_start, function.end_line)
        excluded_lines = _lines_between(
            file.excluded, body_start, function.end_line
        )
    executed = _executed_count(lines, file.missing)
    measured = _coverage_measurement(function, len(lines), excluded_lines, executed)
    return _with_branches(measured, lines, file.branches)


def _with_branches(
    record: crap.Measurement, lines: Iterable[int], branches: dict[int, tuple[int, int]] | None,
) -> crap.Measurement:
    if branches is None:
        return record
    counts = [branches[line] for line in lines if line in branches]
    total = sum(points for points, _ in counts)
    taken = sum(hits for _, hits in counts)
    return replace(record, extra_fields={**record.extra_fields, "branches": total, "covered_branches": taken})


def _with_branch_scores(records: list[crap.Measurement]) -> list[crap.Measurement]:
    scored = []
    for record in records:
        if record.points == 0:
            scored.append(record)
            continue
        total = record.extra_fields.get("branches")
        taken = record.extra_fields.get("covered_branches")
        if type(total) is not int or type(taken) is not int:
            raise UnsupportedError("branch CRAP requires branch coverage from the Python suite")
        coverage = record.hits / record.points
        if total:
            coverage = min(coverage, taken / total)
        scored.append(replace(record, score_coverage=coverage))
    return scored


class _CoverageData(Protocol):
    def has_arcs(self) -> bool:
        ...

    def lines(self, filename: str) -> list[int] | None:
        ...


class _Coverage(Protocol):
    load: Callable[[], None]
    get_data: Callable[[], _CoverageData]
    analysis2: Callable[[str], tuple[str, list[int], list[int], list[int], str]]
    branch_stats: Callable[[str], dict[int, tuple[int, int]]]


def _executed_lines(cover: _Coverage, filename: str) -> list[int]:
    lines = cover.get_data().lines(filename)
    return lines if lines is not None else []


def _parse_selected(
    root: Path, selected: list[str]
) -> tuple[dict[str, tuple[str, list[_MeasuredFunction]]], list[str]]:
    failures: list[str] = []
    parsed: dict[str, tuple[str, list[_MeasuredFunction]]] = {}
    for relative in selected:
        path = root / relative
        try:
            source = path.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError) as error:
            raise GateError(f"cannot read {relative}: {error}") from error
        try:
            functions = _collect_all_functions(relative, source)
        except SyntaxError as error:
            raise GateError(
                f"cannot parse {relative}: {error}"
            ) from error
        parsed[relative] = (source, functions)
        failures.extend(_duplicate_failures(functions))
    return parsed, failures


def definition_identities(root: Path, selected: list[str]) -> list[str]:
    """Return measured callable identities for each selected Python source file."""
    parsed, failures = _parse_selected(root, selected)
    if failures:
        raise GateError("\n".join(failures))
    return [
        function.identity for _, functions in parsed.values() for function in functions
        if isinstance(function.node, (ast.FunctionDef, ast.AsyncFunctionDef))
    ]


def _analyse_file(
    cover: _Coverage, root: Path, relative: str, functions: list[_MeasuredFunction], *, branch: bool = False,
) -> list[crap.Measurement]:
    if not functions:
        return []
    filename = str(root / relative)
    _filename, statements, excluded, missing, _formatted = cover.analysis2(filename)
    executed_lines = _executed_lines(cover, filename)
    branches = cover.branch_stats(filename) if branch else None
    file = _FileCoverage(statements, excluded, missing, executed_lines, branches)
    return [_measure_one(function, file) for function in functions]


def _analyse_coverage(
    root: Path, selected: list[str], evidence: Path, settings: str,
    parsed: dict[str, tuple[str, list[_MeasuredFunction]]],
) -> list[crap.Measurement]:
    if not evidence.is_file():
        raise GateError(f"combined coverage data is missing at {evidence}")
    coverage = import_coverage()
    cover: _Coverage = coverage.Coverage(
        config_file=coverage_config_data(settings, evidence)
    )
    records: list[crap.Measurement] = []
    try:
        cover.load()
        branch = "branch = True\n" in settings
        if branch and not cover.get_data().has_arcs():
            raise UnsupportedError("suite did not produce branch coverage")
        for relative in selected:
            _source, functions = parsed[relative]
            records.extend(_analyse_file(cover, root, relative, functions, branch=branch))
    except (coverage.CoverageException, OSError) as error:
        raise GateError(
            f"cannot analyse coverage data at {evidence}: {error}"
        ) from error
    return records


def measure_records(
    root: Path, selected: list[str], evidence: Path, settings: str,
) -> tuple[list[crap.Measurement], list[str]]:
    """Match Python branches and statements with hits from the gate-owned coverage settings."""
    parsed, failures = _parse_selected(root, selected)
    if failures:
        return [], failures
    return _analyse_coverage(root, selected, evidence, settings, parsed), []


def _definitions(functions: list[_MeasuredFunction]) -> dict[str, _MeasuredFunction]:
    return {
        function.identity: function for function in functions
        if isinstance(function.node, (ast.FunctionDef, ast.AsyncFunctionDef))
    }


def _diff_definitions(
    current: list[_MeasuredFunction], prior: dict[str, _MeasuredFunction],
) -> list[_MeasuredFunction]:
    return [
        function for identity, function in _definitions(current).items()
        if identity not in prior or ast.dump(function.node) != ast.dump(prior[identity].node)
    ]


def _measure_diff_records(
    root: Path, selected: list[str], evidence: Path, settings: str, *, base: str,
) -> tuple[list[crap.Measurement], list[str]]:
    changed = set(impact_anchor.measured_diff_paths(
        root, base, "preflight CRAP changed sources", include_deleted=False,
    ))
    paths = [path for path in selected if path in changed]
    parsed, failures = _parse_selected(root, paths)
    if failures:
        return [], failures
    tree = git(root, ["ls-tree", "-rz", base], "preflight CRAP base tree")
    regular = {row.partition("\t")[2] for row in split_nul(tree) if row.startswith("100")}
    for path, (source, functions) in parsed.items():
        before = git(root, ["show", f"{base}:{path}"], "preflight CRAP base blob") if path in regular else b""
        prior = _definitions(_collect_all_functions(path, before.decode("utf-8")))
        parsed[path] = (source, _diff_definitions(functions, prior))
    measured = _analyse_coverage(root, paths, evidence, settings, parsed)
    for record in measured:
        if record.hits == 0:
            raise MeasurementUnavailableError(
                f"{record.identity}: preflight has no test that reached the changed definition"
            )
    return measured, []


def _excluded_lines_by_file(records: list[crap.Measurement]) -> dict[str, tuple[int, ...]]:
    excluded_by_file: dict[str, set[int]] = {}
    for record in records:
        lines = record.extra_fields["excluded_lines"]
        assert isinstance(lines, (tuple, list))
        excluded_by_file.setdefault(record.path, set()).update(
            line for line in lines if isinstance(line, int)
        )
    return {path: tuple(sorted(lines)) for path, lines in excluded_by_file.items()}


type CrapDriver = Callable[[Path, list[str], Path, str], tuple[list[crap.Measurement], list[str]]]


def _branch_records(
    root: Path, selected: list[str], evidence: Path, settings: str, *, measure: CrapDriver,
) -> tuple[list[crap.Measurement], list[str]]:
    records, failures = measure(root, selected, evidence, settings)
    return _with_branch_scores(records), failures


def _measure_crap(
    root: Path,
    selected: list[str],
    evidence: Path,
    settings: str,
    *, measure: CrapDriver = measure_records,
) -> _CrapMeasurement:
    """Measure every function and outside-function subject in SELECTED."""
    try:
        records, failures = crap.measure(measure, root, selected, evidence, settings)
    except MeasurementUnavailableError as error:
        return _CrapMeasurement([], [str(error)], None)
    if failures:
        return _CrapMeasurement([], failures, None)
    scores = crap.score(records)
    if scores.failures:
        return _CrapMeasurement([], scores.failures, None, crap.partial_report(scores.findings))
    return _CrapMeasurement(scores.findings, [], _excluded_lines_by_file(records))


def _file_present(path: Path | None) -> bool:
    return path is not None and path.is_file()


def _crap_missing_evidence(required: CheckResult) -> str | None:
    if not _file_present(required.evidence_path):
        return "combined coverage data"
    evidence = required.adapter_data
    if not isinstance(evidence, CoverageEvidence) or not evidence.configuration.is_file():
        return "gate coverage configuration"
    return None


def _crap_required(
    prior: dict[str, CheckResult],
    spec: _PythonCrapSpec,
    prefix: str,
) -> tuple[Path | None, str | None, Diagnostics | None, str | None]:
    required = prior.get(spec.requires)
    if required is None or required.outcome != "pass":
        message = f"coverage unreliable: {spec.requires} did not pass"
    else:
        missing = _crap_missing_evidence(required)
        if missing is None:
            assert isinstance(required.adapter_data, CoverageEvidence)
            return required.evidence_path, required.adapter_data.settings, None, None
        message = (
            f"coverage unreliable: {spec.requires} produced no {missing}"
        )
    print(f"{prefix}: {message}", file=sys.stderr)
    return None, None, Diagnostics(error=message), message


def _crap_measure(
    root: Path,
    measure: CrapDriver = measure_records,
    *,
    inputs: _CrapInputs,
    status: _CrapStatus,
) -> tuple[_CrapMeasurement | None, CheckResult | None]:
    check = status.check
    start = status.start
    prefix = status.prefix
    mark_step("CRAP analysis")
    assert inputs.evidence_path is not None
    assert inputs.settings is not None
    try:
        measurement = _measure_crap(
            root,
            inputs.selected,
            inputs.evidence_path,
            inputs.settings,
            measure=partial(_branch_records, measure=measure) if inputs.branch else measure,
        )
    except UnsupportedError as error:
        print(f"{prefix}: {error}", file=sys.stderr)
        return None, ratchet_result(
            check,
            start,
            "unsupported",
            evidence=RatchetEvidence(diagnostics=Diagnostics(error=str(error)), reason=str(error)),
        )
    except GateError as error:
        return None, ratchet_error(check, start, prefix, error)
    if not measurement.failures:
        return measurement, None
    for failure in measurement.failures:
        print(f"{prefix}: {failure}", file=sys.stderr)
    diagnostics = tail_diagnostics(
        measurement.failures, argv=None, exit_code=1
    )
    return None, ratchet_result(
        check,
        start,
        "fail",
        evidence=RatchetEvidence(
            measurement=measurement.partial_report, diagnostics=diagnostics, reason=diagnostics.output_tail
        ),
    )


def _impact_coverage_selection(
    context: AdapterContext, suite: str, selected: list[str],
) -> tuple[list[str], str] | None:
    state = impact_anchor.CURRENT_IMPACT.get()
    anchor = state.anchor if state is not None else None
    if anchor is None or anchor.authority.root != context.root or not anchor.still_current():
        return None
    if any(check.adapter == policy.AdapterName.VERIFICATION for check in context.config.checks.values()):
        return None
    if anchor.full_check(context.check.id) is None:
        return None
    witness = context.prior.get(suite)
    if witness is None:
        return None
    match witness.report_fields.get("test_impact"):
        case {"mode": "delta", "anchor": base, "affected_coverage_files": list(files)}:
            if base != anchor.revision:
                return None
            paths = [path for path in selected if path in anchor.changes or path in files]
            return (paths, anchor.revision) if paths else None
    return None


def _run_python_crap(context: AdapterContext) -> CheckResult:
    """Read the required Python suite evidence and evaluate the resulting coverage-adjusted scores."""
    measure: CrapDriver = deferred_measurement(context.language_drivers, "crap", "python")
    root, check = context.root, context.check
    prefix, prior = context.prefix, context.prior
    _, start, selected, names = adapter_selection(context)
    spec = check.spec
    if not selected:
        reason = (
            f"no files selected (classes: {format_class_names(names)}); "
            "zero inputs is not a pass"
        )
        print(f"{prefix}: {reason}", file=sys.stderr)
        return ratchet_result(check, start, "fail", evidence=RatchetEvidence(reason=reason))

    assert isinstance(spec, _PythonCrapSpec)
    mark_step("coverage evidence validation")
    evidence_path, settings, failure_diagnostics, message = _crap_required(
        prior, spec, prefix
    )
    if message is not None:
        return ratchet_result(
            check,
            start,
            "unsupported",
            evidence=RatchetEvidence(diagnostics=failure_diagnostics, reason=message),
        )

    impact = impact_anchor.CURRENT_IMPACT.get()
    diff_only = impact is not None and impact.diff_base is not None
    comparison = None
    if impact is not None and impact.diff_base is not None:
        comparison = impact.diff_base
        measure = partial(_measure_diff_records, base=comparison)
    elif affected := _impact_coverage_selection(context, spec.requires, selected):
        selected, comparison = affected
    measurement, failure = _crap_measure(
        root,
        measure,
        inputs=_CrapInputs(
            selected=selected, evidence_path=evidence_path, settings=settings, branch=spec.branch,
        ),
        status=_CrapStatus(check=check, start=start, prefix=prefix),
    )
    if failure is not None:
        return failure
    assert measurement is not None
    if diff_only:
        assert check.threshold is not None
        check = replace(check, threshold=min(check.threshold, 6.0))
    result = finish_crap_ratchet(
        check,
        prefix,
        start,
        record=CrapRecord(
            findings=measurement.findings,
            domain_for=lambda _entries: crap.crap_domain(
                [finding.subject for finding in measurement.findings] if diff_only else selected,
                by_subject=diff_only,
            ),
            nouns=("functions", "function"),
            measurement=crap.report(measurement.findings),
        ),
    )
    if result.ratchet is not None:
        result.excluded_lines = measurement.excluded_lines
    if comparison is not None:
        anchor = impact.anchor if impact is not None else None
        if anchor is not None and anchor.revision == comparison and not anchor.still_current():
            raise MeasurementUnavailableError("candidate identity changed during CRAP measurement")
        result.resolved_base = comparison
        result.report_fields["definition_scope"] = "changed"
    return result



ADAPTER = AdapterDescriptor(
    policy.AdapterName.PYTHON_CRAP,
    ("requires", "threshold", "baseline", "coverage"),
    _parse_spec,
    _run_python_crap,
    location_coverage="complete",
    display=crap.display,
    requires_adapter="python_tests",
    runs_suite=True,
    measures="tree",
    dependency="definition",
    layer=policy.DETAIL_LAYER,
    map_fields=MAP_CRAP_FIELDS,
)
