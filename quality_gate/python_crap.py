"""Python CRAP measurement: ast complexity joined with coverage line and branch data.

Cyclomatic complexity starts at one, then adds the table counter's
result for each matching construct. The walk includes nested function
and lambda bodies in the enclosing function's score. Counters for
selections from named tables also receive the scope's boolean-keyed
tables.
"""
from __future__ import annotations

import ast
import sys
from collections.abc import Callable, Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Protocol, overload, runtime_checkable

from . import crap, gate_result
from .adapter_core import (
    Measurement,
    Reporting,
    AdapterContext,
    adapter_selection,
)
from .coverage_tool import CoverageMode, coverage_config_data, coverage_mode, import_coverage
from .files import MeasurementUnavailableError, format_class_names
from .gate_result import (
    measurement_payload,
    CheckResult,
    CoverageEvidence,
    CrapRecord,
    RatchetEvidence,
    finish_crap_ratchet,
    ratchet_error,
    ratchet_result,
    tail_diagnostics,
)
from .languages import CrapDriver, CrapSpec, PYTHON
from .policy import CheckDef, GateError, UnsupportedError
from .python_syntax import is_private_component, read_python
from .runner import Diagnostics, mark_step


_METRIC_VERSIONS = {CoverageMode.LINE: "python-lines/1", CoverageMode.BRANCH: "python-lines-branches/1"}


@runtime_checkable
class _SuiteCoverage(Protocol):
    @property
    def coverage(self) -> CoverageMode:
        ...


def _metric_version(suite: CheckDef | None) -> str:
    if suite is None:
        return _METRIC_VERSIONS[CoverageMode.LINE]
    assert isinstance(suite.spec, _SuiteCoverage)
    return _METRIC_VERSIONS[suite.spec.coverage]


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
    partial_report: crap.CoverageReport | None = None


_REPORTING = Reporting(crap.STATEMENTS, crap.EXECUTED, "no coverage statements in the measured span")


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


TYPING_MODULES = ("typing", "typing_extensions")


def _typing_alias(alias: ast.alias) -> str:
    return alias.asname or alias.name.partition(".")[0]


def _imported_from(statement: ast.ImportFrom, member: str) -> set[str]:
    if statement.module not in TYPING_MODULES:
        return set()
    return {
        _typing_alias(alias)
        for alias in statement.names
        if alias.name == member
    }


def _imported_modules(statement: ast.Import) -> set[str]:
    return {
        _typing_alias(alias)
        for alias in statement.names
        if alias.name in TYPING_MODULES
    }


def _typing_overload(tree: ast.Module) -> tuple[set[str], set[str]]:
    """The names bound to overload and the module aliases of typing."""
    names: set[str] = set()
    modules: set[str] = set()
    for statement in tree.body:
        if isinstance(statement, ast.ImportFrom):
            names.update(_imported_from(statement, "overload"))
        elif isinstance(statement, ast.Import):
            modules.update(_imported_modules(statement))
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


def _ellipsis_body(body: list[ast.stmt]) -> bool:
    return (
        len(body) == 1
        and isinstance(body[0], ast.Expr)
        and isinstance(body[0].value, ast.Constant)
        and body[0].value.value is Ellipsis
    )


def _is_overload(
    node: ast.FunctionDef | ast.AsyncFunctionDef,
    names: set[str],
    modules: set[str],
) -> bool:
    return _ellipsis_body(node.body) and any(
        _overload_decorator(decorator, names, modules)
        for decorator in node.decorator_list
    )


TYPING_PROTOCOL = "Protocol"


def _written_name(node: ast.AST) -> str | None:
    match node:
        case ast.Name(id=name, ctx=ast.Store() | ast.Del()) | ast.arg(arg=name):
            return name
        case ast.Attribute(value=ast.Name(id=name), attr=attr, ctx=ast.Store() | ast.Del()):
            return name if attr == TYPING_PROTOCOL else None
        case ast.ExceptHandler(name=name) | ast.MatchAs(name=name) | ast.MatchStar(name=name):
            return name
        case ast.MatchMapping(rest=name):
            return name
    return None


def _binding_names(node: ast.AST) -> Iterator[str]:
    if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
        yield node.name
        return
    if isinstance(node, (ast.Import, ast.ImportFrom)):
        yield from map(_typing_alias, node.names)
        return
    if (name := _written_name(node)) is not None:
        yield name
    for child in ast.iter_child_nodes(node):
        yield from _binding_names(child)


def _protocol_imports(node: ast.stmt) -> dict[str, str]:
    if isinstance(node, ast.Import):
        return dict.fromkeys(_imported_modules(node), "module")
    if isinstance(node, ast.ImportFrom) and node.level == 0:
        return dict.fromkeys(_imported_from(node, TYPING_PROTOCOL), "direct")
    return {}


def _protocol_binding(node: ast.AST, names: dict[str, str]) -> str | None:
    match node:
        case ast.Subscript(value=value):
            return _protocol_binding(value, names)
        case ast.Name(id=name):
            return names.get(name)
        case ast.Attribute(value=ast.Name(id=name), attr=attribute):
            if attribute == TYPING_PROTOCOL and names.get(name) == "module":
                return "direct"
    return None


def _is_protocol_class(node: ast.ClassDef, names: dict[str, str]) -> bool:
    return any(_protocol_binding(base, names) == "direct" for base in node.bases)


def _protocol_aliases(node: ast.stmt, names: dict[str, str]) -> dict[str, str]:
    match node:
        case ast.Assign(targets=targets, value=value):
            pass
        case ast.AnnAssign(target=target, value=ast.expr() as value):
            targets = [target]
        case _:
            return {}
    binding = _protocol_binding(value, names)
    if binding is None:
        return {}
    return dict.fromkeys((target.id for target in targets if isinstance(target, ast.Name)), binding)


def _update_protocol_bindings(node: ast.stmt, names: dict[str, str]) -> None:
    added = _protocol_imports(node) | _protocol_aliases(node, names)
    for name in _binding_names(node):
        names.pop(name, None)
    names.update(added)


def _function_protocol_bindings(
    node: ast.FunctionDef | ast.AsyncFunctionDef, names: dict[str, str],
) -> dict[str, str]:
    shadowed = set(_binding_names(node.args))
    for statement in node.body:
        shadowed.update(_binding_names(statement))
    return {name: kind for name, kind in names.items() if name not in shadowed}


def _nested_protocol_classes(
    node: ast.AST, names: dict[str, str], enclosing: dict[str, str] | None,
) -> Iterator[ast.ClassDef]:
    for child in ast.iter_child_nodes(node):
        if isinstance(child, (ast.stmt, ast.ExceptHandler, ast.match_case)):
            yield from _protocol_classes(child, names, enclosing)
        if isinstance(child, ast.stmt):
            _update_protocol_bindings(child, names)


def _protocol_classes(
    node: ast.AST, names: dict[str, str], enclosing: dict[str, str] | None = None,
) -> Iterator[ast.ClassDef]:
    outside = names if enclosing is None else enclosing
    if isinstance(node, ast.ClassDef):
        if _is_protocol_class(node, names):
            yield node
        yield from _nested_protocol_classes(node, outside.copy(), outside)
    elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
        yield from _nested_protocol_classes(node, _function_protocol_bindings(node, outside), None)
    else:
        yield from _nested_protocol_classes(node, names.copy(), enclosing)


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
    protocols: set[ast.ClassDef]
    path: str


@dataclass(frozen=True, kw_only=True)
class _CrapInputs:
    selected: list[str]
    evidence_path: Path | None
    settings: str | None


@dataclass(frozen=True, kw_only=True)
class _CrapStatus:
    check: CheckDef
    start: float
    prefix: str


def _measured_definition(
    node: ast.FunctionDef | ast.AsyncFunctionDef, prefix: str, bindings: _TypingBindings, *,
    protocol: bool,
) -> _MeasuredFunction | None:
    body = node.body[1:] if is_docstring(node.body[0]) else node.body
    if protocol and _ellipsis_body(body):
        return None
    if _is_overload(node, bindings.overload_names, bindings.typing_modules):
        return None
    return _MeasuredFunction.from_node(node, bindings.path, prefix, bindings.module_tables)


def _collect_functions(
    nodes: Iterable[ast.AST],
    prefix: str,
    found: list[_MeasuredFunction],
    *,
    bindings: _TypingBindings,
    protocol: bool = False,
) -> None:
    for node in nodes:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            function = _measured_definition(node, prefix, bindings, protocol=protocol)
            if function is not None:
                found.append(function)
                _collect_functions(node.body, f"{function.name}.", found, bindings=bindings)
        elif isinstance(node, ast.ClassDef):
            _collect_functions(
                node.body, f"{prefix}{node.name}.", found,
                bindings=bindings, protocol=node in bindings.protocols,
            )
        else:
            _collect_functions(ast.iter_child_nodes(node), prefix, found, bindings=bindings)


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
        line = vars(node).get("lineno")
        if isinstance(line, int) and line > 0:
            lines.add(line)
    return sorted(lines)


def _last_end_line(nodes: list[ast.AST], default: int) -> int:
    ends: list[int] = []
    for node in nodes:
        node_end = vars(node).get("end_lineno")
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
        for line in _node_lines(list(_walk_outside(node.body)))
        if line > node.lineno
    )


def _lambda_subject(
    node: ast.Lambda, relative: str, module_tables: dict[str, int], *, outside: bool,
) -> _MeasuredFunction | None:
    tables = _boolean_tables(node)
    for name, count in module_tables.items():
        tables[name] = max(tables.get(name, 0), count)
    cc = cyclomatic_complexity(node, tables)
    lines = _lambda_lines(node)
    if not lines and (not outside or cc == 1):
        return None
    return _MeasuredFunction(
        identity=f"{relative}:<lambda@{node.lineno}>",
        path=relative,
        name=f"<lambda@{node.lineno}>",
        node=node,
        start_line=node.lineno,
        end_line=node.end_lineno or node.lineno,
        cc=cc,
        lines=lines,
    )


def _lambda_subjects(
    tree: ast.Module, relative: str, module_tables: dict[str, int]
) -> list[_MeasuredFunction]:
    found: list[_MeasuredFunction] = []
    outside = set(_outside_nodes(tree))
    for node in ast.walk(tree):
        if isinstance(node, ast.Lambda):
            subject = _lambda_subject(node, relative, module_tables, outside=node in outside)
            if subject is not None:
                found.append(subject)
    return found


def _collect_all_functions(
    relative: str, source: str | ast.Module
) -> list[_MeasuredFunction]:
    tree = read_python(relative, source).tree if isinstance(source, str) else source
    overload_names, typing_modules = _typing_overload(tree)
    module_tables = _boolean_tables(tree.body, scoped=True)
    found: list[_MeasuredFunction] = []
    _collect_functions(
        [tree],
        "",
        found,
        bindings=_TypingBindings(
            overload_names=overload_names,
            typing_modules=typing_modules,
            module_tables=module_tables,
            protocols=set(_protocol_classes(tree, {})),
            path=relative,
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
    reporting: Reporting = _REPORTING,
) -> Measurement:
    return Measurement(
        function.identity, function.path, function.start_line, function.end_line,
        function.cc, points, hits, reporting, {crap.EXCLUDED_LINES: sorted(excluded_lines)},
    )


@dataclass(frozen=True)
class _FileCoverage:
    """One file's coverage analysis: statement lines and, in branch mode, branch exits by line."""
    statements: list[int]
    excluded: list[int]
    missing: list[int]
    executed: list[int]
    branches: Mapping[int, tuple[int, int]] | None

    def measured(
        self, function: _MeasuredFunction, lines: list[int], excluded_lines: list[int],
    ) -> Measurement:
        """Score the function's LINES, adding its branch exits and those taken in branch mode."""
        executed = _executed_count(lines, self.missing)
        record = _coverage_measurement(function, len(lines), excluded_lines, executed)
        if self.branches is None:
            return record
        counts = [self.branches[line] for line in lines if line in self.branches]
        extra_fields = record.extra_fields.copy()
        extra_fields["branches"] = sum(total for total, _taken in counts)
        extra_fields["covered_branches"] = sum(taken for _total, taken in counts)
        return replace(record, extra_fields=extra_fields)


def _measure_lambda(function: _MeasuredFunction, file: _FileCoverage) -> Measurement:
    lines = list(function.lines or ())
    if not lines:
        return _coverage_measurement(
            function, 0, [], 0, replace(
                _REPORTING,
                zero_points_reason="lambda body shares the declaration line; put the body on its own line",
            ),
        )
    excluded_lines = _lines_in(file.excluded, set(lines))
    return replace(file, missing=[line for line in lines if line not in file.executed]).measured(
        function, lines, excluded_lines,
    )


def _measure_definition(
    function: _MeasuredFunction, file: _FileCoverage, node: ast.FunctionDef | ast.AsyncFunctionDef,
) -> Measurement:
    body_start = node.body[0].lineno
    if body_start == node.lineno:
        return _coverage_measurement(
            function, 0, [], 0, replace(
                _REPORTING, zero_points_reason="body shares the def line; put the body on its own line",
            ),
        )
    lines = _lines_between(file.statements, body_start, function.end_line)
    excluded = _lines_between(file.excluded, body_start, function.end_line)
    own_lines = set(_node_lines([
        child for statement in node.body for child in _walk_outside(statement)
    ]))
    return replace(
        file.measured(function, lines, excluded),
        own_hits=_executed_count(_lines_in(lines, own_lines), file.missing),
    )


def _measure_one(function: _MeasuredFunction, file: _FileCoverage) -> Measurement:
    """Dispatch the body evidence for functions, lambdas and module statements."""
    node = function.node
    if isinstance(node, ast.Lambda):
        return _measure_lambda(function, file)
    if isinstance(node, ast.Module):
        own_lines = set(function.lines or ())
        return replace(file.measured(
            function, _lines_in(file.statements, own_lines), _lines_in(file.excluded, own_lines),
        ), requires_execution=False)
    assert isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
    return _measure_definition(function, file, node)


class _CoverageData(Protocol):
    def lines(self, filename: str) -> list[int] | None:
        ...

    def has_arcs(self) -> bool:
        ...

    def measured_files(self) -> set[str]:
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
        tree, source, _ = read_python(relative, root / relative)
        functions = _collect_all_functions(relative, tree)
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
    cover: _Coverage, root: Path, relative: str, functions: list[_MeasuredFunction], *, branch: bool,
) -> list[Measurement]:
    if not functions:
        return []
    filename = str(root / relative)
    _filename, statements, excluded, missing, _formatted = cover.analysis2(filename)
    branches = cover.branch_stats(filename) if branch else None
    file = _FileCoverage(statements, excluded, missing, _executed_lines(cover, filename), branches)
    return [_measure_one(function, file) for function in functions]


def _load_usable_evidence(cover: _Coverage, evidence: Path, *, branch: bool) -> None:
    """Load the combined data, refusing it when no file was measured or branch mode has no arcs."""
    cover.load()
    combined = cover.get_data()
    if not combined.measured_files():
        raise GateError(
            f"combined coverage data at {evidence}: expected at least one measured file, "
            "got none; the data is missing or empty"
        )
    if branch and not combined.has_arcs():
        raise GateError(
            f"combined coverage data at {evidence}: expected branch data for coverage = 'branch', "
            "got line data with no arcs"
        )


def _analyse_coverage(
    root: Path, selected: list[str], evidence: Path, settings: str,
    parsed: dict[str, tuple[str, list[_MeasuredFunction]]],
) -> list[Measurement]:
    coverage = import_coverage()
    cover: _Coverage = coverage.Coverage(
        config_file=coverage_config_data(settings, evidence)
    )
    records: list[Measurement] = []
    branch = coverage_mode(settings) is CoverageMode.BRANCH
    try:
        _load_usable_evidence(cover, evidence, branch=branch)
        for relative in selected:
            _source, functions = parsed[relative]
            records.extend(_analyse_file(cover, root, relative, functions, branch=branch))
    except (coverage.CoverageException, OSError) as error:
        raise GateError(
            f"cannot analyse coverage data at {evidence}: {error}"
        ) from error
    return records


def _measure_records(
    root: Path, selected: list[str], evidence: Path, settings: str,
) -> tuple[list[Measurement], list[str]]:
    """Match Python branches and statements with hits from the gate-owned coverage settings."""
    parsed, failures = _parse_selected(root, selected)
    if failures:
        return [], failures
    return _analyse_coverage(root, selected, evidence, settings, parsed), []


def _excluded_lines_by_file(records: list[Measurement]) -> dict[str, tuple[int, ...]]:
    excluded_by_file: dict[str, set[int]] = {}
    for record in records:
        lines = record.extra_fields[crap.EXCLUDED_LINES]
        assert isinstance(lines, (tuple, list))
        excluded_by_file.setdefault(record.path, set()).update(
            line for line in lines if isinstance(line, int)
        )
    return {path: tuple(sorted(lines)) for path, lines in excluded_by_file.items()}


def _measure_crap(
    root: Path,
    selected: list[str],
    evidence: Path,
    settings: str,
) -> _CrapMeasurement:
    """Measure every function and outside-function subject in SELECTED."""
    try:
        records, failures = _measure_records(root, selected, evidence, settings)
    except MeasurementUnavailableError as error:
        return _CrapMeasurement([], [str(error)], None)
    if failures:
        return _CrapMeasurement([], failures, None)
    scores = crap.score(records)
    if scores.failures:
        return _CrapMeasurement(
            [], scores.failures, None, crap.partial_report(scores.findings, is_private_component),
        )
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
    spec: CrapSpec,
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


@overload
def _measurement_with_mode(report: crap.CoverageReport, settings: str) -> gate_result.Measurement:
    ...


@overload
def _measurement_with_mode(
    report: crap.CoverageReport | None, settings: str
) -> gate_result.Measurement | None:
    ...


def _measurement_with_mode(
    report: crap.CoverageReport | None, settings: str
) -> gate_result.Measurement | None:
    """The CRAP measurement payload of REPORT with the coverage mode that SETTINGS measure."""
    payload = measurement_payload(report)
    if payload is None:
        return None
    return {**payload, "coverage_mode": coverage_mode(settings)}


def _crap_measure(
    root: Path,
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
            measurement=_measurement_with_mode(measurement.partial_report, inputs.settings),
            diagnostics=diagnostics, reason=diagnostics.output_tail,
        ),
    )


def _run_python_crap(context: AdapterContext) -> CheckResult:
    """Read the required Python suite evidence and evaluate the resulting coverage-adjusted scores."""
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

    assert isinstance(spec, CrapSpec)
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

    measurement, failure = _crap_measure(
        root,
        inputs=_CrapInputs(selected=selected, evidence_path=evidence_path, settings=settings),
        status=_CrapStatus(check=check, start=start, prefix=prefix),
    )
    if failure is not None:
        return failure
    assert measurement is not None and settings is not None
    result = finish_crap_ratchet(
        check,
        prefix,
        start,
        record=CrapRecord(
            findings=measurement.findings,
            domain_for=lambda _entries: crap.crap_domain(selected),
            nouns=("functions", "function"),
            measurement=_measurement_with_mode(
                crap.report(measurement.findings, is_private_component), settings
            ),
        ),
    )
    if result.ratchet is not None:
        result.excluded_lines = measurement.excluded_lines
    return result


DRIVER = CrapDriver(
    requires_suite_coverage=PYTHON,
    metric_version=_metric_version,
    measure=_run_python_crap,
    coverage_scored_functions=True,
    provides_suite_coverage=True,
    declaration_evidence="excluded_lines",
)
