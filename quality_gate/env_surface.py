"""Inventory environment accesses and provide the Python and Emacs Lisp readers."""
from __future__ import annotations

import ast
import builtins
import hashlib
import json
import os
import re
from collections import Counter
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path
from typing import Final, TypeGuard

from . import policy, ratchet, static_findings
from .guidance import AdapterGuidance
from .adapter_core import (
    CatalogRule,
    AdapterContext,
    AdapterDescriptor,
    ProfileRule,
    adapter_selection,
    language_measurement,
)
from .elisp_batch import batch_command
from .files import (
    ELISP_SUFFIX, PYTHON_SUFFIX, SOURCE_LANGUAGE_BY_SUFFIX, MeasurementUnavailableError,
    partition_languages, source_languages,
)
from .gate_result import CheckResult
from .languages import EnvironmentDriver, EnvironmentFinding
from .policy import GateError, ParsedSpec, RawTable, check_keys, config_error, describe, string
from .python_syntax import (
    DICT_GET,
    PYTHON_EVALUATORS,
    PYTHON_NAMESPACE_FIELDS,
    SUBPROCESS_LAUNCHES,
    PythonImports,
    read_python,
)
from .run_state import RunState, read_result
from .runner import read_child, temporary_directory

KEY_FIELD: Final = "key"


def _access_signature(node: ast.AST, key: ast.AST | str | None, access: str) -> str:
    operand = ast.dump(key) if isinstance(key, ast.AST) else key
    value = json.dumps([access, ast.dump(node), operand], ensure_ascii=True)
    return hashlib.sha256(value.encode("ascii")).hexdigest()


def _argument(call: ast.Call, position: int, keyword: str) -> ast.expr | None:
    for arg in call.keywords:
        if arg.arg == keyword:
            return arg.value
    if position < len(call.args) and not any(
        isinstance(arg, ast.Starred) for arg in call.args[:position + 1]
    ):
        return call.args[position]
    return None


_OS_ENV_ARGUMENTS = {
    "execle": 2, "execlpe": 2,
    "execve": 2, "execvpe": 2,
    "spawnle": 3, "spawnlpe": 3,
    "spawnve": 3, "spawnvpe": 3,
    "posix_spawn": 2, "posix_spawnp": 2,
}


def _os_process_environment(call: ast.Call, target: str) -> ast.expr | None:
    module, _, function = target.rpartition(".")
    if module != "os" or function not in _OS_ENV_ARGUMENTS:
        return None
    position = _OS_ENV_ARGUMENTS[function]
    if function.startswith(("execl", "spawnl")):
        position = max(position, len(call.args) - 1)
    return _argument(call, position, "env")


def _process_environment(call: ast.Call, target: str) -> ast.expr | None:
    if target.startswith("subprocess."):
        return next((arg.value for arg in call.keywords if arg.arg == "env"), None)
    return _os_process_environment(call, target)


_KEYED_METHODS = {
    DICT_GET: "read", "__getitem__": "read",
    "pop": "write", "setdefault": "write", "__setitem__": "write", "__delitem__": "write",
}
_NAMESPACE_FIELDS = PYTHON_NAMESPACE_FIELDS | {"__setattr__", "__delattr__", "f_builtins", "f_locals"}
_MODULE_LOADS = PYTHON_EVALUATORS | {globals.__name__}
_LOCAL_LOADS = frozenset(function.__name__ for function in (locals, vars))
_CAPABILITIES = frozenset(function.__name__ for function in (setattr, delattr))
_PROCESS_MODULES = frozenset(
    {os.__name__, builtins.__name__} | {target.partition(".")[0] for target in SUBPROCESS_LAUNCHES}
)
_PROCESS_ATTRIBUTES = {target.removeprefix("subprocess.") for target in SUBPROCESS_LAUNCHES} | {
    "environ", "copy", "dict", "__code__",
}
_IDENTIFIER_FIELDS = {
    ast.Name: "id", ast.arg: "arg", ast.FunctionDef: "name", ast.AsyncFunctionDef: "name",
    ast.ClassDef: "name",
    ast.ExceptHandler: "name", ast.MatchAs: "name", ast.MatchStar: "name", ast.MatchMapping: "rest",
    ast.TypeVar: "name", ast.TypeVarTuple: "name", ast.ParamSpec: "name",
}


def _identifier(node: ast.AST) -> str | None:
    if isinstance(node, ast.alias):
        return node.asname or node.name.partition(".")[0]
    field = _IDENTIFIER_FIELDS.get(type(node))
    name = getattr(node, field) if field is not None else None
    return name if isinstance(name, str) else None


def _binding_counts(nodes: Iterable[ast.AST]) -> Counter[str]:
    return Counter(
        name for node in nodes if not (isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load))
        if (name := _identifier(node)) is not None
    )


def _module_imports(nodes: list[ast.AST]) -> dict[str, str]:
    imports: dict[str, str] = {}
    for node in nodes:
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            imports.update(PythonImports([node]).names)
    return imports


def _namespace_node(node: ast.AST) -> bool:
    match node:
        case ast.ImportFrom(names=aliases):
            return any(alias.name == "*" for alias in aliases)
        case ast.Name(id=name, ctx=ast.Load()):
            return name in _MODULE_LOADS
        case ast.Attribute(attr=field) | ast.Constant(value=field):
            return field in _NAMESPACE_FIELDS
        case ast.Call(func=ast.Name(id=name), args=[_, *_]):
            return name == vars.__name__
    return False


def _root_name(node: ast.AST) -> str | None:
    while isinstance(node, ast.Attribute):
        node = node.value
    return node.id if isinstance(node, ast.Name) else None


def _called_names(func: ast.expr) -> set[str]:
    return {
        node.attr if isinstance(node, ast.Attribute) else node.id
        for node in ast.walk(func) if isinstance(node, (ast.Attribute, ast.Name))
    }


class _ProcessReach:
    """Decide which dynamic constructs can change the names a child environment is judged by."""

    def __init__(self, nodes: list[ast.AST]) -> None:
        imports = _module_imports(nodes)
        self.process = {*_PROCESS_MODULES, dict.__name__} | {
            name for name, target in imports.items() if target.partition(".")[0] in _PROCESS_MODULES
        }
        self.mutators = {*_CAPABILITIES, "patch"} | {
            name for name, target in imports.items() if target.rpartition(".")[2] in _CAPABILITIES
        }

    def names_process(self, call: ast.Call) -> bool:
        """Report whether a call names a process module or the dict builtin, by name or dotted string."""
        return any(
            isinstance(node, ast.Name) and node.id in self.process
            or isinstance(node, ast.Constant) and str(node.value).partition(".")[0] in _PROCESS_MODULES
            for node in ast.walk(call)
        )

    def process_store(self, node: ast.AST) -> bool:
        """Report a store or deletion of a launch or environment attribute on a process name."""
        return (
            isinstance(node, ast.Attribute) and not isinstance(node.ctx, ast.Load)
            and node.attr in _PROCESS_ATTRIBUTES and _root_name(node.value) in self.process
        )

    def module_wide(self, node: ast.AST) -> bool:
        """Report a construct that can rebind what any function in the module resolves."""
        if _namespace_node(node) or self.process_store(node):
            return True
        return isinstance(node, ast.Call) and bool(_called_names(node.func) & self.mutators) and (
            self.names_process(node)
        )


def _local_namespace(node: ast.AST) -> bool:
    return isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load) and node.id in _LOCAL_LOADS


def _direct_imports(statement: ast.stmt, bindings: Counter[str], names: dict[str, str]) -> None:
    if isinstance(statement, (ast.Import, ast.ImportFrom)):
        names.update(
            (name, target) for name, target in PythonImports([statement]).names.items() if bindings[name] == 1
        )


def _qualified(node: ast.AST | None, names: dict[str, str]) -> str:
    if isinstance(node, ast.Name):
        return names.get(node.id, "")
    if isinstance(node, ast.Attribute):
        return f"{_qualified(node.value, names)}.{node.attr}"
    return ""


def _explicit_keywords(call: ast.Call) -> bool:
    return all(keyword.arg is not None for keyword in call.keywords)


def _copy_source(node: ast.expr) -> ast.expr | None:
    match node:
        case ast.Call(func=ast.Attribute(value=source, attr="copy"), args=[], keywords=[]):
            return source
    return None


def _literal_inheritance(value: ast.Dict, names: dict[str, str]) -> ast.expr | None:
    unpacked = []
    for key, item in zip(value.keys, value.values, strict=True):
        match key:
            case None:
                unpacked.append(item)
            case ast.Constant(value=str()):
                pass
            case _:
                return None
    if len(unpacked) == 1 and _qualified(unpacked[0], names) == "os.environ":
        return unpacked[0]
    return None


def _forwarded_mapping(
    value: ast.expr, names: dict[str, str], *, builtin_dict: bool,
) -> ast.expr | None:
    match value:
        case ast.Dict():
            return _literal_inheritance(value, names)
        case ast.Call(func=ast.Name(id="dict"), args=[source]) if builtin_dict and _explicit_keywords(value):
            return source if _qualified(source, names) == "os.environ" else None
    copied = _copy_source(value)
    return copied if _qualified(copied, names) == "os.environ" else None


def _forwarded_argument(statement: ast.stmt, names: dict[str, str]) -> ast.Name | None:
    match statement:
        case (ast.Assign(value=ast.Call() as call) | ast.Expr(value=ast.Call() as call)
              | ast.Return(value=ast.Call() as call)):
            target = _qualified(call.func, names)
            if target in SUBPROCESS_LAUNCHES and _explicit_keywords(call):
                argument = _process_environment(call, target)
                return argument if isinstance(argument, ast.Name) else None
    return None


class _ChildEnvironments:
    def __init__(self, tree: ast.Module) -> None:
        self.nodes = list(ast.walk(tree))
        self.bindings = _binding_counts(self.nodes)

    def record(self, reader: _PythonReader, tree: ast.Module) -> None:
        reach = _ProcessReach(self.nodes)
        if any(reach.module_wide(node) for node in self.nodes):
            return
        names: dict[str, str] = {}
        for statement in tree.body:
            _direct_imports(statement, self.bindings, names)
            for node in ast.walk(statement):
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    self.function(reader, node, names.copy())

    def function(
        self, reader: _PythonReader, function: ast.FunctionDef | ast.AsyncFunctionDef, names: dict[str, str],
    ) -> None:
        nodes = list(ast.walk(function))
        if any(isinstance(node, (ast.Global, ast.Nonlocal)) or _local_namespace(node) for node in nodes):
            return
        uses = Counter(map(_identifier, nodes))
        for source, destination in zip(function.body, function.body[1:], strict=False):
            _direct_imports(source, self.bindings, names)
            self.assignment(reader, source, destination, names, uses)

    def assignment(
        self, reader: _PythonReader, source: ast.stmt, destination: ast.stmt,
        names: dict[str, str], uses: Counter[str | None],
    ) -> None:
        match source:
            case ast.Assign(targets=[ast.Name(id=name)], value=value) if uses[name] == 2:
                argument = _forwarded_argument(destination, names)
                if argument is None or argument.id != name:
                    return
                inherited = _forwarded_mapping(value, names, builtin_dict=self.bindings["dict"] == 0)
                if inherited is not None:
                    reader.consumed.update((argument, inherited))
                    reader.child_writes(value)


class _PythonReader(ast.NodeVisitor):
    """Resolve imported names and inventory environment operations in the AST."""

    def __init__(self, tree: ast.Module, path: str) -> None:
        self.names = PythonImports(tree.body).names
        self.constants = _string_constants(tree)
        self.path = path
        self.findings: list[EnvironmentFinding] = []
        self.consumed: set[ast.AST] = set()
        _ChildEnvironments(tree).record(self, tree)

    def visit_body(self, body: list[ast.stmt], names: dict[str, str]) -> None:
        previous = self.names
        self.names = names | PythonImports(body).names
        try:
            for statement in body:
                self.visit(statement)
        finally:
            self.names = previous

    def visit_FunctionDef(self, node: ast.FunctionDef | ast.AsyncFunctionDef) -> None:
        body = set(node.body)
        for child in ast.iter_child_nodes(node):
            if child not in body:
                self.visit(child)
        arguments = node.args
        parameters = [*arguments.posonlyargs, *arguments.args, *arguments.kwonlyargs,
                      arguments.vararg, arguments.kwarg]
        shadowed = {arg.arg: "" for arg in parameters if arg is not None}
        self.visit_body(node.body, self.names | shadowed)

    visit_AsyncFunctionDef = visit_FunctionDef

    def visit_ClassDef(self, node: ast.ClassDef) -> None:
        for expression in [*node.bases, *node.keywords, *node.decorator_list]:
            self.visit(expression)
        self.visit_body(node.body, self.names)

    def qualified(self, node: ast.AST | None) -> str:
        return _qualified(node, self.names)

    def environ(self, node: ast.AST | None) -> bool:
        return self.qualified(node) in ("os.environ", "os.environb")

    def record(self, node: ast.AST, key: ast.AST | str | None, access: str, *, keyed: bool = False) -> None:
        value = key.value if isinstance(key, ast.Constant) else key
        if isinstance(key, ast.Name):
            value = self.constants.get(key.id)
        name = value if isinstance(value, str) else None
        kind = access if name is not None else "computed"
        signature = _access_signature(node, key, access)
        line: object = vars(node).get("lineno")
        assert isinstance(line, int)
        self.findings.append(
            EnvironmentFinding(name, self.path, line, kind, signature, access == "read" and keyed)
        )

    def visit(self, node: ast.AST) -> None:
        if node not in self.consumed and self.environ(node):
            self.record(node, None, "read")
        super().visit(node)

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        if not node.level and node.module == "os" and node.names[0].name == "*":
            self.record(node, None, "read", keyed=True)

    def visit_Assign(self, node: ast.Assign | ast.AnnAssign) -> None:
        if node.value is not None and self.environ(node.value):
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            for target in targets:
                if isinstance(target, ast.Name):
                    self.names[target.id] = self.qualified(node.value)
                    self.consumed.update((target, node.value))
        self.generic_visit(node)

    visit_AnnAssign = visit_Assign

    def visit_Subscript(self, node: ast.Subscript) -> None:
        if self.environ(node.value):
            self.consumed.add(node.value)
            self.record(node, node.slice, "read" if isinstance(node.ctx, ast.Load) else "write", keyed=True)
        self.generic_visit(node)

    def visit_Compare(self, node: ast.Compare) -> None:
        operands = [node.left, *node.comparators]
        for left, op, right in zip(operands[:-1], node.ops, node.comparators, strict=True):
            if isinstance(op, (ast.In, ast.NotIn)) and self.environ(right):
                self.consumed.add(right)
                self.record(node, left, "read", keyed=True)
        self.generic_visit(node)

    def inherited(self, value: ast.expr) -> bool:
        if value in self.consumed:
            return True
        if self.environ(value):
            self.consumed.add(value)
            return True
        if self.is_copy(value):
            method = value.func
            assert isinstance(method, ast.Attribute)
            self.consumed.add(method.value)
            return True
        return False

    def dict_writes(self, value: ast.Dict, *, inherited: bool) -> None:
        for key, item in zip(value.keys, value.values, strict=True):
            if inherited and key is None and self.environ(item):
                self.consumed.add(item)
            else:
                self.record(key or item, key, "write")

    def pair_writes(self, value: ast.List | ast.Tuple) -> None:
        for pair in value.elts:
            if isinstance(pair, (ast.List, ast.Tuple)) and len(pair.elts) == 2:
                self.record(pair.elts[0], pair.elts[0], "write")
            else:
                self.record(pair, None, "write")

    def mapping(self, call: ast.Call, value: ast.expr, *, inherited: bool) -> None:
        if inherited and self.inherited(value):
            return
        if isinstance(value, ast.Dict):
            self.dict_writes(value, inherited=inherited)
        elif not inherited and isinstance(value, (ast.List, ast.Tuple)):
            self.pair_writes(value)
        else:
            self.record(call, None, "write")

    def is_copy(self, node: ast.expr) -> TypeGuard[ast.Call]:
        return self.environ(_copy_source(node))

    def child_writes(self, value: ast.expr) -> None:
        match value:
            case ast.Dict():
                for key in value.keys:
                    if key is not None:
                        self.record(key, key, "write")
            case ast.Call(func=ast.Name()):
                self.keyword_writes(value)

    def update(self, node: ast.Call) -> None:
        for value in node.args:
            self.mapping(node, value, inherited=False)
        self.keyword_writes(node)

    def keyword_writes(self, node: ast.Call) -> None:
        for arg in node.keywords:
            self.record(arg, arg.arg, "write")

    def environment_method(self, node: ast.Call, method: ast.Attribute) -> None:
        if method.value in self.consumed:
            return
        self.consumed.add(method.value)
        if method.attr == "update":
            self.update(node)
        else:
            access = _KEYED_METHODS.get(method.attr)
            key = _argument(node, 0, KEY_FIELD) if access else None
            self.record(node, key, access or "read", keyed=access is not None)

    def visit_Call(self, node: ast.Call) -> None:
        target = self.qualified(node.func)
        if target in ("os.getenv", "os.getenvb", "os.putenv", "os.unsetenv"):
            access = "read" if target.startswith("os.getenv") else "write"
            self.record(node, _argument(node, 0, KEY_FIELD), access, keyed=True)
        elif isinstance(node.func, ast.Attribute) and self.environ(node.func.value):
            self.environment_method(node, node.func)
        else:
            environment = _process_environment(node, target)
            if environment is not None:
                self.mapping(node, environment, inherited=True)
        self.generic_visit(node)


def _string_constants(tree: ast.Module) -> dict[str, str]:
    """Resolve string constants with a single binding in the module."""
    bindings = _binding_counts(ast.walk(tree))
    constants: dict[str, str] = {}
    for statement in tree.body:
        match statement:
            case (ast.Assign(targets=[ast.Name(id=name)], value=ast.Constant(value=str() as value))
                  | ast.AnnAssign(target=ast.Name(id=name), value=ast.Constant(value=str() as value))):
                if bindings[name] == 1:
                    constants[name] = value
    return constants


def _python_findings(root: Path, path: str) -> list[EnvironmentFinding]:
    tree = read_python(path, root / path).tree
    reader = _PythonReader(tree, path)
    reader.visit(tree)
    return reader.findings


def _elisp_findings(root: Path, files: list[str], budget: int) -> tuple[list[EnvironmentFinding], list[str]]:
    helper = Path(__file__).with_name("elisp") / "qg-env-surface.el"
    names = " ".join(json.dumps(path, ensure_ascii=False) for path in files)
    try:
        with temporary_directory(prefix="qg-env-surface-") as temporary:
            report = RunState(Path(temporary)).result
            form = f"(qg-env-surface--run '({names}) {json.dumps(str(report), ensure_ascii=False)})"
            command = batch_command(helper, form)
            read_child(command, cwd=root, budget=budget)
            document = read_result(report, json.loads)
        return [EnvironmentFinding(**row) for row in document["findings"]], document["errors"]
    except (OSError, TypeError, ValueError, KeyError) as error:
        return [], [f"cannot read Emacs Lisp files {', '.join(files)}: {error}"]


def _python_source(path: Path) -> bool:
    if SOURCE_LANGUAGE_BY_SUFFIX.get(path.suffix) == "python":
        return True
    if not path.is_file() or path.is_symlink():
        return False
    with path.open("rb") as source:
        line = source.readline(4096)
    return re.match(rb"#![ \t]*(?:/[^ \t]*/)?(?:env[ \t]+(?:[-][^ \t]+[ \t]+|[^ \t=]+=[^ \t]*[ \t]+)*)?"
                    rb"python(?:3(?:\.[0-9]+)?)?(?:[ \t\r\n]|$)", line) is not None


def measure(
    root: Path, files: list[str], *, budget: int = 30,
) -> tuple[list[EnvironmentFinding], list[str]]:
    """Read each selected file and return inventory rows and driver errors."""
    findings: list[EnvironmentFinding] = []
    errors: list[str] = []
    elisp = []
    for path in sorted(set(files)):
        try:
            if path.endswith(ELISP_SUFFIX):
                elisp.append(path)
            elif _python_source(root / path):
                findings.extend(_python_findings(root, path))
            else:
                errors.append(f"{path}: no env_surface driver")
        except (OSError, SyntaxError, ValueError) as error:
            detail = str(error).removeprefix(f"{path}: ")
            errors.append(f"cannot read {path}: {detail}")
    if elisp:
        rows, failures = _elisp_findings(root, elisp, budget)
        findings.extend(rows)
        errors.extend(failures)
    return sorted(findings, key=lambda row: (row.path, row.line)), errors


@dataclass(frozen=True)
class _AllowEntry:
    owner: str
    name: str | None = None
    prefix: str | None = None

    def matches(self, name: str) -> bool:
        if self.prefix is not None:
            return name.startswith(self.prefix)
        return name == self.name

    @property
    def subject(self) -> str:
        """Name the selector this allowlist entry matches."""
        return f"name={self.name}" if self.name is not None else f"prefix={self.prefix}"


@dataclass(frozen=True)
class _EnvSurfaceSpec:
    allow: tuple[_AllowEntry, ...]
    allow_computed_python: bool

    def permits(self, row: EnvironmentFinding) -> bool:
        if row.name is None:
            return self.allow_computed_python and not row.keyed_read and row.path.endswith(PYTHON_SUFFIX)
        return any(entry.matches(row.name) for entry in self.allow)


_ALLOW_OWNER = "owner"


def _env_allow_entry[Value](raw: Value, path: Path, key: str) -> _AllowEntry:
    if not isinstance(raw, dict):
        raise config_error(path, key, "an allowlist table", describe(raw))
    check_keys(raw, ("name", "prefix", _ALLOW_OWNER), path, key)
    selectors = raw.keys() & {"name", "prefix"}
    if len(selectors) != 1:
        raise config_error(path, key, "exactly one of name or prefix", repr(raw))
    selector, = selectors
    return _AllowEntry(
        string(raw, _ALLOW_OWNER, path, f"{key}.owner"),
        **{selector: string(raw, selector, path, f"{key}.{selector}")},
    )


def _env_allowances(
    allowed: tuple[_AllowEntry, ...], *, computed: bool, key: str,
) -> tuple[policy.Allowance, ...]:
    allowances = [
        policy.Allowance("env-allow", f"{key}.allow", entry.subject) for entry in allowed
    ]
    if computed:
        allowances.append(policy.Allowance(
            "env-computed", f"{key}.allow_computed_python", "allow_computed_python=true",
        ))
    return tuple(allowances)


def _env_surface_spec(raw: RawTable, root: Path, path: Path, key: str) -> ParsedSpec:
    """Parse an allowlist, defaulting to no allowed names."""
    entries = raw.get("allow", [])
    if not isinstance(entries, list):
        raise config_error(path, f"{key}.allow", "an array of tables", describe(entries))
    allowed = tuple(
        _env_allow_entry(entry, path, f"{key}.allow[{index}]")
        for index, entry in enumerate(entries)
    )
    computed = raw.get("allow_computed_python", False)
    if not isinstance(computed, bool):
        raise config_error(path, f"{key}.allow_computed_python", "a boolean", describe(computed))
    return ParsedSpec(
        _EnvSurfaceSpec(allowed, computed), "env-surface/1", ("static",), threshold=0,
        allowances=_env_allowances(allowed, computed=computed, key=key),
    )


def _env_occurrence(row: EnvironmentFinding) -> static_findings.Occurrence:
    location = ratchet.Location(row.path, row.line, row.line)
    identity = (row.access, row.name, row.signature)
    return static_findings.Occurrence(
        row.path, identity, (location,), dict(row.report()), rule=f"{ADAPTER.name}/{row.access}",
    )


def _run_env_surface(context: AdapterContext) -> CheckResult:
    """Report the complete inventory and fail on unapproved access or unread files."""
    spec, start, selected, _classes = adapter_selection(context)
    assert isinstance(spec, _EnvSurfaceSpec)
    findings, errors = _measure_environment(context, selected)
    measurement: static_findings.SourceMeasurement = {"findings": [row.report() for row in findings]}
    return static_findings.source_occurrences(
        context,
        start,
        measurement,
        "environment",
        evidence=static_findings.SourceEvidence(
            rows=(_env_occurrence(row) for row in findings if not spec.permits(row)), errors=errors,
        ),
    )


def _measure_environment(
    context: AdapterContext, selected: list[str],
) -> tuple[list[EnvironmentFinding], list[str]]:
    try:
        sources = source_languages(context.root, selected, context.classes)
    except GateError as error:
        return [], [str(error).replace("cannot read shebang of ", "cannot read ", 1)]
    findings: list[EnvironmentFinding] = []
    errors: list[str] = []
    for language, paths in partition_languages(sources).items():
        try:
            reader: EnvironmentDriver = language_measurement(
                context.language_drivers, ADAPTER.name, language,
            )
        except MeasurementUnavailableError as error:
            errors.extend(f"{path}: {error}" for path in paths)
            continue
        rows, failures = reader(context.root, paths)
        findings.extend(rows)
        errors.extend(failures)
    return sorted(findings, key=lambda row: (row.path, row.line)), errors


ADAPTER = AdapterDescriptor(
    "env_surface",
    ("allow", "allow_computed_python"),
    _env_surface_spec,
    _run_env_surface,
    runs_suite=False,
    judges_tests=True,
    judges_non_code=False,
    measures="tree",
    profile_rule=ProfileRule(0, "env_surface", required=True, coverage_priority=8),
    layer=policy.INTERFACE_LAYER,
    guidance=AdapterGuidance(
        principle=(
            "Give callers explicit choices through arguments or flags and keep the environment to "
            "declared external interfaces."
        ),
        fixes=(
            "Remove a private environment variable and its readers and writers.",
            "Pass a caller's choice directly as an argument or flag.",
            "Declare the real owner of a required external environment interface.",
        ),
        refused=(
            "Inventing or renaming a private environment variable.",
            "Using a broad declaration to hide undeclared access.",
        ),
    ),
    rules=(
        CatalogRule('read', ('python', 'lisp', 'bash')), CatalogRule('write', ('python', 'lisp', 'bash')), CatalogRule('computed', ('python', 'lisp', 'bash')),
    ),
)
