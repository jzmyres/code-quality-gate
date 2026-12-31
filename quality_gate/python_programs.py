"""Read Python string literals and recognize Python programs."""
from __future__ import annotations

import ast
from collections.abc import Iterator
from pathlib import Path

from . import comments, embedded_programs
from .graph_evidence import SourceReadError
from .python_syntax import read_python


def _joined_member(part: ast.expr) -> str:
    """Render one formatted-string member, using zero for an interpolated value."""
    return part.value if isinstance(part, ast.Constant) and isinstance(part.value, str) else "0"


def _joined_literal(joined: ast.JoinedStr) -> tuple[int, str]:
    """Return the line and rendered text of one formatted string literal."""
    return joined.lineno, "".join(map(_joined_member, joined.values))


def _joined_nested(joined: ast.JoinedStr) -> Iterator[tuple[int, str]]:
    """Yield string literals inside the interpolated expressions of a formatted string."""
    for part in joined.values:
        if isinstance(part, ast.FormattedValue):
            yield from _embedded_python_literals(part)


def _embedded_python_literals(node: ast.AST) -> Iterator[tuple[int, str]]:
    """Yield the line and text of each Python string literal, rendering formatted values as zero."""
    for child in ast.iter_child_nodes(node):
        if isinstance(child, ast.JoinedStr):
            yield _joined_literal(child)
            yield from _joined_nested(child)
        elif isinstance(child, ast.Constant) and isinstance(child.value, str):
            yield child.lineno, child.value
        else:
            yield from _embedded_python_literals(child)


def _python_program_definitions(text: str) -> int:
    """Count functions and classes when TEXT is Python, else zero."""
    if "def" not in text and "class" not in text:
        return 0
    try:
        program = read_python("<embedded>", text).tree
    except SourceReadError:
        return 0
    return sum(
        isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))
        for node in ast.walk(program)
    )


def _python_embedded_file(source: Path, path: str) -> list[embedded_programs.SourceText]:
    tree = read_python(path, source).tree
    return [
        embedded_programs.SourceText(path, line, text)
        for line, text in _embedded_python_literals(tree)
    ]


def _measure_embedded_programs(
    context: comments.CommentSource, files: list[str],
) -> tuple[list[embedded_programs.SourceText], list[comments.ReadError]]:
    """Read each Python string literal with its source path and line."""
    return comments.read_files(
        context.root, files, _python_embedded_file,
        (OSError, SyntaxError, ValueError, RecursionError),
    )


def _measure_program_definitions(
    _context: comments.CommentSource, texts: list[str],
) -> list[int]:
    """Count functions and classes when Python reads each text as a program."""
    return [_python_program_definitions(text) for text in texts]


EMBEDDED_PROGRAMS = embedded_programs.ProgramReaders(
    _measure_embedded_programs, _measure_program_definitions,
)
