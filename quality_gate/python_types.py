"""Run and decode the pinned mypy checker for Python source files."""
from __future__ import annotations

import ast
import itertools
import os
import re
from os.path import abspath
from pathlib import Path

from .env_surface import PythonImports
from .gate_result import LINE_FIELD
from .json_input import field, load_json, mapping
from .lint import Diagnostic, LintToolError
from .policy import GateError
from .python_syntax import read_python
from .python_crap import TYPING_MODULES
from .runner import COMPLETED, EXECUTION_ERROR, RunLimits, RunResult, mark_step, run
from .static_findings import DIAGNOSTIC_CODE_FIELD
from .tools import installed_tool
from .type_check import TypesSpec


_PACKAGES = ("mypy", "mypy_extensions", "pathspec", "typing_extensions")
_BOOTSTRAP = (
    "import runpy, sys\n"
    "sys.path[:0] = sys.argv[1:5]\n"
    "del sys.argv[1:5]\n"
    "runpy.run_module('mypy', run_name='__main__')\n"
)
_BLOCKER = re.compile(r"(.+?)(?::([1-9][0-9]*))?: (error|note): (.+?)(?:  \[([\w-]+)\])?")
_BLOCKER_LINE = 1
_BLOCKER_RULE = "blocker"
_MYPY_REPORTS = frozenset((COMPLETED, code) for code in (0, 1, 2))
_ESCAPE_NAMES = {
    "builtins": ("getattr", "hasattr"),
    **dict.fromkeys(TYPING_MODULES, ("cast",)),
}
_BUILTIN_NAMES = {name: f"builtins.{name}" for name in _ESCAPE_NAMES["builtins"]}
_CAST_NAMES = frozenset(f"{module}.cast" for module in TYPING_MODULES)


def _escape_imports(body: list[ast.stmt]) -> dict[str, str]:
    imports = PythonImports(body).names
    module = imports.get("*", "").removesuffix(".*")
    imports.update((name, f"{module}.{name}") for name in _ESCAPE_NAMES.get(module, ()))
    return imports


class _TypeEscapes(ast.NodeVisitor):
    def __init__(self, path: str, tree: ast.Module) -> None:
        self.path = path
        self.names = _BUILTIN_NAMES | _escape_imports(tree.body)
        self.rows: list[Diagnostic] = []
        self.visit(tree)

    def _visit_body(self, body: list[ast.stmt], shadowed: dict[str, str]) -> None:
        previous = self.names
        self.names = previous | shadowed | _escape_imports(body)
        try:
            for statement in body:
                self.visit(statement)
        finally:
            self.names = previous

    def visit_FunctionDef(self, node: ast.FunctionDef | ast.AsyncFunctionDef) -> None:
        for child in filter(lambda child: child not in node.body, ast.iter_child_nodes(node)):
            self.visit(child)
        args = node.args
        parameters = (*args.posonlyargs, *args.args, *args.kwonlyargs, args.vararg, args.kwarg)
        self.names[node.name] = ""
        self._visit_body(node.body, {parameter.arg: "" for parameter in parameters if parameter})

    visit_AsyncFunctionDef = visit_FunctionDef

    def visit_ClassDef(self, node: ast.ClassDef) -> None:
        for child in itertools.chain(node.bases, node.keywords, node.decorator_list, node.type_params):
            self.visit(child)
        self._visit_body(node.body, {})

    def visit(self, node: ast.AST) -> None:
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            self.names.update(_escape_imports([node]))
        super().visit(node)

    def _qualified(self, expression: ast.expr | None) -> str:
        match expression:
            case ast.Name(id=name):
                return self.names.get(name, "")
            case ast.Attribute(value=ast.Name(id=name), attr=attribute):
                return f"{self.names.get(name, '')}.{attribute}"
        return ""

    def visit_Assign(self, node: ast.Assign | ast.AnnAssign) -> None:
        self.generic_visit(node)
        if node.value is None:
            return
        targets = node.targets if isinstance(node, ast.Assign) else [node.target]
        qualified = self._qualified(node.value)
        for target in targets:
            if isinstance(target, ast.Name):
                self.names[target.id] = qualified

    visit_AnnAssign = visit_Assign

    def visit_Call(self, node: ast.Call) -> None:
        name = self._qualified(node.func)
        if name in _CAST_NAMES:
            self.rows.append(Diagnostic(
                self.path, node.lineno, "cast", "Replace typing.cast with validation",
            ))
        if name in _BUILTIN_NAMES.values() and _literal_attribute(node):
            self.rows.append(Diagnostic(
                self.path, node.lineno, "dynamic-attribute", "Use a direct attribute reference",
            ))
        self.generic_visit(node)


def _literal_attribute(node: ast.Call) -> bool:
    match node.args:
        case [_, ast.Constant(value=str()), *_]:
            return True
        case _:
            return False


def _blocker_line(position: int | None) -> int:
    return position if position is not None and position > 0 else _BLOCKER_LINE


def _blocker_rule(code: str | None) -> str:
    return code or _BLOCKER_RULE


def _mypy_diagnostic(line: str, root: Path) -> Diagnostic | None:
    row = mapping(load_json(line), "mypy diagnostic")
    label = "invalid mypy diagnostic"
    filename = field(row.get("file"), str, label)
    message = field(row.get("message"), str, label)
    if row.get("severity") == "note":
        return None
    if row.get("severity") != EXECUTION_ERROR:
        raise ValueError(label)
    position = row.get(LINE_FIELD)
    code = row.get(DIAGNOSTIC_CODE_FIELD)
    path = Path(abspath(root / filename)).relative_to(root).as_posix()
    return Diagnostic(
        path,
        _blocker_line(position if type(position) is int else None),
        _blocker_rule(code if isinstance(code, str) else None),
        message,
    )


def _blocker_diagnostic(blocker: re.Match[str], root: Path) -> Diagnostic:
    filename, position, _severity, message, code = blocker.groups()
    path = Path(abspath(root / filename)).relative_to(root).as_posix()
    return Diagnostic(
        path, _blocker_line(int(position) if position is not None else None), _blocker_rule(code), message,
    )


def _mypy_blockers(lines: list[str], root: Path, stderr: str) -> list[Diagnostic]:
    if not lines:
        raise ValueError(f"exit 2 without diagnostics: {stderr.strip()}")
    rows = []
    for line in lines:
        blocker = _BLOCKER.fullmatch(line)
        if blocker is None:
            raise ValueError(f"invalid mypy blocker diagnostic: {line!r}")
        if blocker.group(3) == "note":
            continue
        rows.append(_blocker_diagnostic(blocker, root))
    if not rows:
        raise ValueError(f"exit 2 without diagnostics: {stderr.strip()}")
    return rows


def _mypy_json_report(lines: list[str], root: Path, *, errors_expected: bool) -> list[Diagnostic]:
    rows = []
    for line in lines:
        if (row := _mypy_diagnostic(line, root)) is not None:
            rows.append(row)
    if bool(rows) != errors_expected:
        raise ValueError("expected complete mypy JSON matching the exit status")
    return rows


def _mypy_report(child: RunResult, root: Path) -> list[Diagnostic]:
    if (child.execution, child.returncode) not in _MYPY_REPORTS:
        details = child.error or child.stderr_text.strip()
        raise ValueError(f"{child.execution}, exit {child.returncode}: {details}")
    lines = child.stdout.decode("utf-8").strip().splitlines()
    if child.returncode == 2:
        return _mypy_blockers(lines, root, child.stderr_text)
    return _mypy_json_report(lines, root, errors_expected=child.returncode == 1)


def _escape_diagnostics(root: Path, files: list[str], diagnostics: list[Diagnostic]) -> list[Diagnostic]:
    syntax_errors = {row.path for row in diagnostics if row.rule == "syntax"}
    rows: list[Diagnostic] = []
    for path in files:
        if path not in syntax_errors:
            tree = read_python(path, root / path).tree
            rows.extend(_TypeEscapes(path, tree).rows)
    return rows


def measure(root: Path, files: list[str], spec: TypesSpec) -> list[Diagnostic]:
    """Run the pinned type checker with repository inputs and return source diagnostics."""
    mark_step("mypy types command")
    try:
        packages = [str(installed_tool(name)[1]) for name in _PACKAGES]
        environment = os.environ.copy()
        environment["MYPYPATH"] = os.pathsep.join(str(root / item) for item in spec.python_import_roots)
        child = run(
            ["python3", "-I", "-B", "-S", "-c", _BOOTSTRAP, *packages, "--strict", "--config-file=",
             "--cache-dir=/dev/null", "--explicit-package-bases", "--output=json", "--no-error-summary",
             "--", *files],
            cwd=root, env=environment,
            limits=RunLimits(budget_seconds=spec.budget_seconds, capture_limit=None),
        )
        diagnostics = _mypy_report(child, root)
    except (GateError, OSError, SyntaxError, ValueError) as error:
        raise LintToolError("mypy", files, str(error)) from error
    return diagnostics + _escape_diagnostics(root, files, diagnostics)
