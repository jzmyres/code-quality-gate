"""Read shared facts about Python source, launch options, tests, and module paths."""
from __future__ import annotations

import ast
import io
import re
import tokenize
from collections.abc import Sequence
from pathlib import Path

from . import comments
from .adapter_core import AdapterContext
from .graph_evidence import SourceReadError
from .launches import Entry, Words, operand_index
from .python_crap import code_body
from .python_graph import PythonImports
from .python_syntax import read_python

_PYTHON_OPTION = re.compile(rb"-(?![^-cmWX]*m).*", re.DOTALL)
_PYTHON_MODULE_OPTION = re.compile(rb"-[^-cmWX]*m(.*)", re.DOTALL)
_PYTHON_CODE_OPTION = re.compile(rb"-(?:[^-cmWX]*c.*)?", re.DOTALL)
_PYTHON_VALUE_OPTION = re.compile(rb"-(?:[^-cmWX]*[WX]|-check-hash-based-pycs)")


def _python_option_width(literal: bytes | None) -> int | None:
    """Return the option width, 0 for the script or module, or None for code or stdin."""
    if literal is None or not _PYTHON_OPTION.fullmatch(literal):
        return 0
    if literal == b"--":
        return -1
    if _PYTHON_CODE_OPTION.fullmatch(literal):
        return None
    return 2 if _PYTHON_VALUE_OPTION.fullmatch(literal) else 1


def interpreter_entries[Word](
    _name: str, arguments: Sequence[Word], words: Words[Word],
) -> Sequence[tuple[Entry, Word]]:
    """Read the entries a Python command names after its options."""
    index = operand_index(arguments, words, _python_option_width)
    if index is None or index >= len(arguments):
        return ()
    option = _PYTHON_MODULE_OPTION.fullmatch(words.encoded(arguments[index]))
    if option is None:
        return ((Entry.SCRIPT, arguments[index]),)
    if option[1]:
        return ((Entry.MODULE, words.inline(option[1].decode(errors="surrogatepass"))),)
    return tuple((Entry.MODULE, word) for word in arguments[index + 1:index + 2])


def _python_findings(source: Path, path: str) -> list[comments.Finding]:
    _, content, encoding = read_python(path, source)
    has_bom = encoding == "utf-8-sig"
    tokens = tokenize.generate_tokens(io.StringIO(content).readline)
    return [
        comments.Finding.from_text(path, token.start[0], token.string)
        for token in tokens if token.type == tokenize.COMMENT
        and not (
            token.start[0] == 1 and not has_bom
            and comments.shebang_words(token.line.rstrip("\n"))
        )
    ]


def measure_comments(
    context: comments.CommentSource, files: list[str],
) -> tuple[list[comments.Finding], list[comments.ReadError]]:
    """Scan valid Python source for comments, retaining read and parse failures."""
    errors = (OSError, SyntaxError, tokenize.TokenError, ValueError)
    return comments.read_files(context.root, files, _python_findings, errors)


def _defines_python_tests(tree: ast.Module) -> bool:
    """Find a test method under unittest's name prefix, or a module-level test function."""
    scopes = [("test_", tree.body)]
    scopes.extend(("test", node.body) for node in ast.walk(tree) if isinstance(node, ast.ClassDef))
    return any(
        isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name.startswith(prefix)
        for prefix, body in scopes for node in body
    )


def test_definitions(root: Path, path: str) -> bool:
    """Tell a test-flagged Python file that holds test cases from its support files."""
    try:
        tree = read_python(path, root / path).tree
    except (SourceReadError, OSError):
        return True
    return _defines_python_tests(tree)


def module_paths(
    context: AdapterContext, paths: list[str], modules: set[str],
) -> set[str]:
    """Return the Python files that the module names, or their main modules, resolve to."""
    modules = modules | {f"{name}.__main__" for name in modules}
    imports = PythonImports.from_repository(context.root, context.config.python_import_roots)
    return {path for path, names in imports.identities(paths).items() if names & modules}


def measure_code_forms(root: Path, files: list[str]) -> dict[str, str]:
    """Serialize each Python file's syntax tree without comments, layout or docstrings."""
    forms = {}
    for path in files:
        tree = read_python(path, root / path, fresh=True).tree
        tree.body = code_body(tree)
        for node in ast.walk(tree):
            if isinstance(node, (ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
                node.body = code_body(node) or [ast.Pass()]
        forms[path] = ast.dump(tree)
    return forms
