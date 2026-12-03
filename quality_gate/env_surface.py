"""Inventory environment accesses and provide the Python and Emacs Lisp readers."""
from __future__ import annotations

import ast
import hashlib
import json
import re
import sys
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import TypeGuard

from . import policy, ratchet, static_findings
from .adapter_core import AdapterContext, AdapterDescriptor, adapter_selection, language_measurement
from .comments import ShellCommentParser
from .elisp_batch import batch_command
from .files import ELISP_SUFFIX, PYTHON_SUFFIX, source_languages
from .gate_result import (
    ACCESS_FIELD,
    KEY_FIELD,
    LINE_FIELD,
    NAME_FIELD,
    PATH_FIELD,
    CheckResult,
    check_result,
)
from .policy import GateError, ParsedSpec, baseline_path, check_keys, config_error, describe, string
from .run_state import RunState, read_result
from .runner import read_child, temporary_directory
from .shell_syntax import parse_shell


@dataclass(frozen=True)
class Finding:
    """Locate an environment read, write or computed access for policy comparison."""
    name: str | None
    path: str
    line: int
    access: str
    signature: str | None = field(default=None, compare=False, repr=False)

    def report(self) -> dict[str, str | int | None]:
        """Export the access kind, variable spelling and source coordinates."""
        return {
            NAME_FIELD: self.name, PATH_FIELD: self.path, LINE_FIELD: self.line, ACCESS_FIELD: self.access,
        }


def _access_signature(node: ast.AST, key: ast.AST | str | None, access: str) -> str:
    operand = ast.dump(key) if isinstance(key, ast.AST) else key
    value = json.dumps([access, ast.dump(node), operand], ensure_ascii=True)
    return hashlib.sha256(value.encode("ascii")).hexdigest()



class PythonImports(ast.NodeVisitor):
    """Collect import bindings in a lexical scope."""

    def __init__(self, body: list[ast.stmt]) -> None:
        self.names: dict[str, str] = {}
        for statement in body:
            self.visit(statement)

    def visit_Import(self, node: ast.Import) -> None:
        """Record direct module imports so environment calls can be recognized through aliases."""
        for alias in node.names:
            module = alias.name.split(".")[0]
            self.names[alias.asname or module] = alias.name if alias.asname else module

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        """Record imported environment operations and their bound local names."""
        for alias in node.names:
            self.names[alias.asname or alias.name] = f"{'.' * node.level}{node.module}.{alias.name}"

    def visit_FunctionDef(self, node: ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef) -> None:
        """Leave nested imports to their own scope."""
        return None

    visit_AsyncFunctionDef = visit_ClassDef = visit_FunctionDef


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
    "get": "read", "__getitem__": "read",
    "pop": "write", "setdefault": "write", "__setitem__": "write", "__delitem__": "write",
}


class _PythonReader(ast.NodeVisitor):
    """Resolve imported names and inventory environment operations in the AST."""

    def __init__(self, tree: ast.Module, path: str) -> None:
        self.names = PythonImports(tree.body).names
        self.path = path
        self.findings: list[Finding] = []
        self.consumed: set[ast.AST] = set()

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
        if isinstance(node, ast.Name):
            return self.names.get(node.id, "")
        if isinstance(node, ast.Attribute):
            return f"{self.qualified(node.value)}.{node.attr}"
        return ""

    def environ(self, node: ast.AST | None) -> bool:
        return self.qualified(node) in ("os.environ", "os.environb")

    def record(self, node: ast.AST, key: ast.AST | str | None, access: str) -> None:
        value = key.value if isinstance(key, ast.Constant) else key
        name = value if isinstance(value, str) else None
        kind = access if name is not None else "computed"
        signature = _access_signature(node, key, access)
        line: object = vars(node).get("lineno")
        assert isinstance(line, int)
        self.findings.append(Finding(name, self.path, line, kind, signature))

    def visit(self, node: ast.AST) -> None:
        if node not in self.consumed and self.environ(node):
            self.record(node, None, "read")
        super().visit(node)

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        if not node.level and node.module == "os" and node.names[0].name == "*":
            self.record(node, None, "read")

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
            self.record(node, node.slice, "read" if isinstance(node.ctx, ast.Load) else "write")
        self.generic_visit(node)

    def visit_Compare(self, node: ast.Compare) -> None:
        operands = [node.left, *node.comparators]
        for left, op, right in zip(operands[:-1], node.ops, node.comparators, strict=True):
            if isinstance(op, (ast.In, ast.NotIn)) and self.environ(right):
                self.consumed.add(right)
                self.record(node, left, "read")
        self.generic_visit(node)

    def inherited(self, value: ast.expr) -> bool:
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
        return (
            isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
            and node.func.attr == "copy" and self.environ(node.func.value)
            and not node.args and not node.keywords
        )

    def update(self, node: ast.Call) -> None:
        for value in node.args:
            self.mapping(node, value, inherited=False)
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
            self.record(node, key, access or "read")

    def visit_Call(self, node: ast.Call) -> None:
        target = self.qualified(node.func)
        if target in ("os.getenv", "os.getenvb", "os.putenv", "os.unsetenv"):
            access = "read" if target.startswith("os.getenv") else "write"
            self.record(node, _argument(node, 0, KEY_FIELD), access)
        elif isinstance(node.func, ast.Attribute) and self.environ(node.func.value):
            self.environment_method(node, node.func)
        else:
            environment = _process_environment(node, target)
            if environment is not None:
                self.mapping(node, environment, inherited=True)
        self.generic_visit(node)


def _python_findings(root: Path, path: str) -> list[Finding]:
    tree = ast.parse((root / path).read_bytes(), filename=path)
    reader = _PythonReader(tree, path)
    reader.visit(tree)
    return reader.findings


def _elisp_findings(root: Path, files: list[str], emacs: str, budget: int) -> tuple[list[Finding], list[str]]:
    helper = Path(__file__).with_name("elisp") / "qg-env-surface.el"
    names = " ".join(json.dumps(path, ensure_ascii=False) for path in files)
    try:
        with temporary_directory(prefix="qg-env-surface-") as temporary:
            report = RunState(Path(temporary)).result
            form = f"(qg-env-surface-run '({names}) {json.dumps(str(report), ensure_ascii=False)})"
            command = batch_command(emacs, helper, form)
            read_child(command, cwd=root, budget=budget)
            document = read_result(report, json.loads)
        return [Finding(**row) for row in document["findings"]], document["errors"]
    except (OSError, TypeError, ValueError, KeyError) as error:
        return [], [f"cannot read Emacs Lisp files {', '.join(files)}: {error}"]


def _python_source(path: Path) -> bool:
    if path.suffix == PYTHON_SUFFIX:
        return True
    if not path.is_file() or path.is_symlink():
        return False
    with path.open("rb") as source:
        line = source.readline(4096)
    return re.match(rb"#![ \t]*(?:/[^ \t]*/)?(?:env[ \t]+(?:[-][^ \t]+[ \t]+|[^ \t=]+=[^ \t]*[ \t]+)*)?"
                    rb"python(?:3(?:\.[0-9]+)?)?(?:[ \t\r\n]|$)", line) is not None


def measure(
    root: Path, files: list[str], emacs: str = "emacs", budget: int = 30, *,
    shell: tuple[Sequence[Finding], Sequence[str]] = ((), ()),
) -> tuple[list[Finding], list[str]]:
    """Read each selected file and return inventory rows and driver errors."""
    findings, errors = list(shell[0]), list(shell[1])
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
            errors.append(f"cannot read {path}: {error}")
    if elisp:
        rows, failures = _elisp_findings(root, elisp, emacs, budget)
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


def _env_allow_entry(raw: object, path: Path, key: str) -> _AllowEntry:
    if not isinstance(raw, dict):
        raise config_error(path, key, "an allowlist table", describe(raw))
    check_keys(raw, ("name", "prefix", "owner"), path, key)
    selectors = raw.keys() & {"name", "prefix"}
    if len(selectors) != 1:
        raise config_error(path, key, "exactly one of name or prefix", repr(raw))
    selector, = selectors
    return _AllowEntry(
        string(raw, "owner", path, f"{key}.owner"),
        **{selector: string(raw, selector, path, f"{key}.{selector}")},
    )


def _env_surface_spec(raw: dict[str, object], root: Path, path: Path, key: str) -> ParsedSpec:
    """Parse an allowlist, defaulting to no allowed names."""
    entries = raw.get("allow", [])
    if not isinstance(entries, list):
        raise config_error(path, f"{key}.allow", "an array of tables", describe(entries))
    allowed = tuple(
        _env_allow_entry(entry, path, f"{key}.allow[{index}]")
        for index, entry in enumerate(entries)
    )
    return ParsedSpec(allowed, "env-surface/1", ("static",), threshold=0,
                      baseline=baseline_path(raw, root, path, key))


def _env_violations(
    findings: list[Finding], allow: tuple[_AllowEntry, ...]
) -> list[Finding]:
    return [
        row for row in findings
        if row.name is None or not any(entry.matches(row.name) for entry in allow)
    ]


def _env_problems(findings: list[Finding], allow: tuple[_AllowEntry, ...]) -> list[str]:
    return [
        f"{row.path}:{row.line}: {row.access} {row.name!r}"
        for row in _env_violations(findings, allow)
    ]


def _env_occurrence(row: Finding) -> static_findings.Occurrence:
    location = ratchet.Location(row.path, row.line, row.line)
    identity = (row.access, row.name, row.signature)
    return static_findings.Occurrence(row.path, identity, (location,), dict(row.report()))


def _env_failure_reason(errors: list[str], violations: int) -> str | None:
    messages = list(errors)
    if violations:
        messages.append(f"{violations} environment accesses are outside the allowlist or computed")
    return "\n".join(messages) or None


def _is_environment_allowlist(value: object) -> TypeGuard[tuple[_AllowEntry, ...]]:
    return isinstance(value, tuple) and all(isinstance(entry, _AllowEntry) for entry in value)


def _run_env_surface(context: AdapterContext) -> CheckResult:
    """Report the complete inventory and fail on unapproved access or unread files."""
    allow, start, selected, _classes = adapter_selection(context)
    assert _is_environment_allowlist(allow)
    findings, errors = _measure_environment(context, selected)
    measurement: dict[str, object] = {"findings": [row.report() for row in findings]}
    if context.check.baseline is not None:
        occurrences = (_env_occurrence(row) for row in _env_violations(findings, allow))
        return static_findings.source_occurrences(
                   context,
                   start,
                   measurement,
                   "environment",
                   evidence=static_findings.SourceEvidence(rows=occurrences, errors=errors))
    violations = _env_problems(findings, allow)
    for problem in [*errors, *violations]:
        print(f"{context.prefix}: {problem}", file=sys.stderr)
    reason = _env_failure_reason(errors, len(violations))
    return check_result(
        context.check, start, "fail" if reason else "pass", reason=reason,
        measurement=measurement,
    )


def _measure_environment(
    context: AdapterContext, selected: list[str],
) -> tuple[list[Finding], list[str]]:
    try:
        sources = source_languages(context.root, selected, context.config, context.classes)
    except GateError as error:
        return [], [str(error).replace("cannot read shebang of ", "cannot read ", 1)]
    shell = [path for path, language in sources.items() if language == "bash"]
    other = [path for path, language in sources.items() if language != "bash"]
    shell_driver: _EnvironmentDriver = language_measurement(
        context.language_drivers, policy.AdapterName.ENV_SURFACE, "bash",
    )
    rows = shell_driver(context.root, shell, parse_shell)
    return measure(context.root, other, shell=rows)


type _EnvironmentDriver = Callable[
    [Path, list[str], ShellCommentParser], tuple[list[Finding], list[str]],
]


ADAPTER = AdapterDescriptor(
    policy.AdapterName.ENV_SURFACE,
    ("allow", "baseline"),
    _env_surface_spec,
    _run_env_surface,
    runs_suite=False,
    measures="tree",
    dependency="file",
    layer=policy.INTERFACE_LAYER,
)
