"""Read Python module identities and syntax tables."""
from __future__ import annotations

import ast
import os.path
import symtable
from collections.abc import Iterable, Iterator
from dataclasses import dataclass
from pathlib import Path

from .files import SourceLanguage
from .graph_evidence import SourceReadError
from .python_syntax import read_python


def _import_names(path: Path) -> Iterator[str]:
    parts = path.with_suffix("").parts
    if not all(part.isidentifier() for part in parts):
        return
    yield ".".join(parts)
    if len(parts) > 1 and path.name == "__init__.py":
        yield ".".join(parts[:-1])


@dataclass(frozen=True)
class PythonImports:
    """Repository paths and identities used by graph and mutation analysis."""

    root: Path
    roots: tuple[str, ...]

    @classmethod
    def from_repository(cls, root: Path, roots: tuple[str, ...]) -> PythonImports:
        """Validate import roots as real directories inside the checkout before resolving module names."""
        canonical_root = root.resolve()
        for relative in roots:
            directory = canonical_root / relative
            if Path(os.path.realpath(directory)) != directory or not directory.is_dir():
                raise ValueError(
                    f"python_import_roots: {relative!r}: expected an existing repository directory"
                )
        return cls(root, roots)

    def directories(self, source: Path | None = None) -> list[str]:
        """Provide configured import roots followed by the source file's own parent."""
        directories = [str(self.root / directory) for directory in self.roots]
        if source is not None:
            directories.append(str(self.root / source.parent))
        return directories

    def _relative_paths(self, source: Path) -> Iterator[Path]:
        for directory in self.roots:
            if source.is_relative_to(directory):
                yield source.relative_to(directory)

    def package(self, source: Path) -> tuple[str, ...]:
        """Infer the source's package from its most specific import root or its repository path."""
        relative = min(self._relative_paths(source), key=lambda path: len(path.parts), default=source)
        return relative.parts[:-1]

    def _names(self, source: Path) -> Iterator[str]:
        if source.suffix == SourceLanguage.PYTHON.suffix:
            for relative in self._relative_paths(source):
                yield from _import_names(relative)

    def identities(self, paths: Iterable[str]) -> dict[str, frozenset[str]]:
        """Index module names for source files, rejecting names supplied by multiple files."""
        providers: dict[str, str] = {}
        identities = {}
        for path in sorted(set(paths)):
            names = frozenset(self._names(Path(path)))
            for name in sorted(names):
                previous = providers.setdefault(name, path)
                if previous != path:
                    raise ValueError(f"ambiguous Python module {name!r}: {previous}, {path}")
            identities[path] = names
        return identities


def callee_parts(node: ast.expr) -> tuple[str, ...]:
    """Split a simple name or attribute chain into its ordered identifiers."""
    attributes = []
    while isinstance(node, ast.Attribute):
        attributes.append(node.attr)
        node = node.value
    return (node.id, *reversed(attributes)) if isinstance(node, ast.Name) else ()


def parse_source(root: Path, source: str) -> tuple[ast.Module, symtable.SymbolTable]:
    """Read a Python file and build both its syntax tree and lexical binding table."""
    try:
        tree, text, _ = read_python(source, root / source)
        table = symtable.symtable(text, source, "exec")
    except SourceReadError as error:
        reason = str(error).removeprefix(f"{source}: ")
        raise SourceReadError(
            f"{source}: expected readable, valid Python source, got {reason}",
            line=error.line, stage=error.stage,
        ) from error
    except (SyntaxError, RecursionError) as error:
        line = (error.lineno or 1) if isinstance(error, SyntaxError) else 1
        raise SourceReadError(
            f"{source}: expected readable, valid Python source, got {error}", line=line,
        ) from error
    return tree, table
