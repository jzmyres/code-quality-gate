"""Run and decode the pinned mypy checker for Python source files."""
from __future__ import annotations

import ast
import itertools
import os
import re
import sys
import sysconfig
from os.path import abspath
from pathlib import Path
from typing import ClassVar, override

from .json_input import JsonValue, field, load_json, mapping
from .lint import Diagnostic, LintToolError
from .policy import GateError
from .python_syntax import AstWalker, NodeHandlers, PythonImports, read_python, syntax_handlers
from .python_crap import TYPING_MODULES
from .runner import ExecutionOutcome, RunLimits, RunResult, CheckDeadline, run
from .static_findings import DIAGNOSTIC_CODE_FIELD
from .tools import installed_tool
from .type_check import MYPY, TypesSpec


_MYPY_PINS = {
    ".cpython-312-x86_64-linux-gnu.so": "mypy_cp312",
    ".cpython-313-x86_64-linux-gnu.so": "mypy_cp313",
}
_MIN_GLIBC = (2, 17)
_SUPPORT_PACKAGES = ("mypy_extensions", "pathspec", "typing_extensions")


def _glibc_supports_compiled() -> bool:
    try:
        value = os.confstr("CS_GNU_LIBC_VERSION")
    except (AttributeError, OSError, ValueError):
        return False
    if not value:
        return False
    name, _, version = value.partition(" ")
    if name != "glibc":
        return False
    parts = version.split(".")
    return len(parts) >= 2 and all(part.isascii() and part.isdigit() for part in parts[:2]) and (
        int(parts[0]), int(parts[1])
    ) >= _MIN_GLIBC


def _mypy_package() -> Path:
    suffix = sysconfig.get_config_var("EXT_SUFFIX")
    pin = _MYPY_PINS.get(suffix) if isinstance(suffix, str) else None
    if pin is not None and _glibc_supports_compiled():
        return installed_tool(pin, fallback=MYPY)[1]
    return installed_tool(MYPY)[1]


_OMITTED_ERROR_CODE = "exhaustive-match"
_BOOTSTRAP = (
    "import runpy, sys\n"
    "sys.path[:0] = sys.argv[1:5]\n"
    "omitted = sys.argv[5]\n"
    "del sys.argv[1:6]\n"
    "from mypy.errorcodes import error_codes\n"
    "sys.argv[1:1] = [\n"
    "    f'--enable-error-code={code}'\n"
    "    for code, entry in sorted(error_codes.items())\n"
    "    if not entry.default_enabled and code != omitted\n"
    "]\n"
    "runpy.run_module('mypy', run_name='__main__')\n"
)
_BLOCKER = re.compile(r"(.+?)(?::([1-9][0-9]*))?: (error|note): (.+?)(?:  \[([\w-]+)\])?")
_BLOCKER_LINE = 1
_BLOCKER_RULE = "blocker"
_MYPY_REPORTS = frozenset((ExecutionOutcome.COMPLETED, code) for code in (0, 1, 2))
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


class _TypeEscapes(AstWalker):
    def __init__(self, path: str, tree: ast.Module) -> None:
        self.path = path
        self.names = _BUILTIN_NAMES | _escape_imports(tree.body)
        self.rows: list[Diagnostic] = []
        self.walk(tree)

    def _visit_body(self, body: list[ast.stmt], shadowed: dict[str, str]) -> None:
        previous = self.names
        self.names = previous | shadowed | _escape_imports(body)
        try:
            for statement in body:
                self.walk(statement)
        finally:
            self.names = previous

    def _function_def(self, node: ast.FunctionDef | ast.AsyncFunctionDef) -> None:
        for child in filter(lambda child: child not in node.body, ast.iter_child_nodes(node)):
            self.walk(child)
        args = node.args
        parameters = (*args.posonlyargs, *args.args, *args.kwonlyargs, args.vararg, args.kwarg)
        self.names[node.name] = ""
        self._visit_body(node.body, {parameter.arg: "" for parameter in parameters if parameter})

    def _class_def(self, node: ast.ClassDef) -> None:
        for child in itertools.chain(node.bases, node.keywords, node.decorator_list, node.type_params):
            self.walk(child)
        self._visit_body(node.body, {})

    @override
    def walk(self, node: ast.AST) -> None:
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            self.names.update(_escape_imports([node]))
        super().walk(node)

    def _qualified(self, expression: ast.expr | None) -> str:
        match expression:
            case ast.Name(id=name):
                return self.names.get(name, "")
            case ast.Attribute(value=ast.Name(id=name), attr=attribute):
                return f"{self.names.get(name, '')}.{attribute}"
        return ""

    def _assign(self, node: ast.Assign | ast.AnnAssign) -> None:
        self._walk_children(node)
        if node.value is None:
            return
        targets = node.targets if isinstance(node, ast.Assign) else [node.target]
        qualified = self._qualified(node.value)
        for target in targets:
            if isinstance(target, ast.Name):
                self.names[target.id] = qualified

    def _call(self, node: ast.Call) -> None:
        name = self._qualified(node.func)
        if name in _CAST_NAMES:
            self.rows.append(Diagnostic(
                self.path, node.lineno, "cast", "Replace typing.cast with validation",
                catalog_rule="cast",
            ))
        if name in _BUILTIN_NAMES.values():
            match node.args:
                case [_, ast.Constant(value=str()), *_]:
                    self.rows.append(Diagnostic(
                        self.path, node.lineno, "dynamic-attribute", "Use a direct attribute reference",
                        catalog_rule="dynamic-attribute",
                    ))
        self._walk_children(node)

    _handlers: ClassVar[NodeHandlers] = syntax_handlers(_function_def, _class_def, _assign, _call)


def _blocker_line(position: JsonValue) -> int:
    return position if type(position) is int and position > 0 else _BLOCKER_LINE


def _blocker_rule(code: JsonValue) -> str:
    return code if isinstance(code, str) and code else _BLOCKER_RULE


def _mypy_diagnostic(line: str, root: Path) -> Diagnostic | None:
    row = mapping(load_json(line), "mypy diagnostic")
    label = "invalid mypy diagnostic"
    filename = field(row.get("file"), str, label)
    message = field(row.get("message"), str, label)
    if row.get("severity") == "note":
        return None
    if not all((row.get("severity") == ExecutionOutcome.RUN_ERROR, filename, message)):
        raise ValueError(label)
    path = Path(abspath(root / filename)).relative_to(root).as_posix()
    return Diagnostic(
        path, _blocker_line(row.get("line")), _blocker_rule(row.get(DIAGNOSTIC_CODE_FIELD)),
        message,
        catalog_rule=MYPY,
    )


def _blocker_diagnostic(blocker: re.Match[str], root: Path) -> Diagnostic:
    filename, position, _severity, message, code = blocker.groups()
    path = Path(abspath(root / filename)).relative_to(root).as_posix()
    return Diagnostic(
        path, _blocker_line(int(position or 0)), _blocker_rule(code), message, catalog_rule=MYPY,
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


def _escape_diagnostics(root: Path, files: list[str]) -> list[Diagnostic]:
    rows: list[Diagnostic] = []
    for path in files:
        rows.extend(_TypeEscapes(path, read_python(path, root / path).tree).rows)
    return rows


def measure(root: Path, files: list[str], spec: TypesSpec) -> list[Diagnostic]:
    """Run the pinned type checker with repository inputs and return source diagnostics."""
    escapes = _escape_diagnostics(root, files)
    CheckDeadline.mark("mypy types command")
    try:
        packages = [str(_mypy_package()), *(str(installed_tool(name)[1]) for name in _SUPPORT_PACKAGES)]
        environment = {
            "MYPYPATH": os.pathsep.join(str(root / item) for item in spec.python_import_roots),
        }
        child = run(
            [sys.executable, "-I", "-B", "-S", "-c", _BOOTSTRAP, *packages, _OMITTED_ERROR_CODE,
             "--strict", "--warn-unreachable", "--config-file=", "--cache-dir=/dev/null",
             "--explicit-package-bases", "--output=json", "--no-error-summary", "--", *files],
            cwd=root, env=environment,
            limits=RunLimits(budget_seconds=spec.budget_seconds, capture_limit=None),
        )
        diagnostics = _mypy_report(child, root)
    except (GateError, OSError, SyntaxError, ValueError) as error:
        raise LintToolError("mypy", files, str(error)) from error
    return diagnostics + escapes
