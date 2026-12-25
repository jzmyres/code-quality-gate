"""Rewrite source files in ways that keep the language's meaning."""

from __future__ import annotations

import ast
import io
import re
import symtable
import tokenize
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass, field
from functools import cache

from quality_gate import shell_syntax
from quality_gate.files import Source, SourceLanguage
from quality_gate.json_input import JsonValue

type Rewriter = Callable[[str], str]
type _Span = tuple[int, int]
type _LispForm = re.Match[str] | list[_LispForm]


@dataclass
class _Names:
    """Hold the names a source binds locally, the names it uses otherwise, and where each name stands."""

    local: set[str] = field(default_factory=set)
    other: set[str] = field(default_factory=set)
    spans: list[_Span] = field(default_factory=list)


def _starts(source: str) -> list[int]:
    return [0, *(match.end() for match in re.finditer("\n", source))]


def _python_names(source: str) -> _Names:
    names = _Names()
    tables = [symtable.symtable(source, "source.py", "exec")]
    while tables:
        table = tables.pop()
        tables.extend(table.get_children())
        for symbol in table.get_symbols():
            variable = not (symbol.is_imported() or symbol.is_namespace())
            local = table.get_type() == "function" and symbol.is_local() and variable
            if local:
                names.local.add(symbol.get_name())
            elif not symbol.is_free():
                names.other.add(symbol.get_name())
    for node in ast.walk(ast.parse(source)):
        match node:
            case ast.Attribute(attr=str(name)) | ast.keyword(arg=str(name)):
                names.other.add(name)
            case ast.alias():
                names.other.update(re.findall(r"\w+", f"{node.name} {node.asname}"))
            case ast.arguments(kwonlyargs=keywords):
                names.other.update(argument.arg for argument in keywords)
            case ast.MatchClass(kwd_attrs=attributes):
                names.other.update(attributes)
    starts = _starts(source)
    names.spans = [
        (starts[token.start[0] - 1] + token.start[1], starts[token.end[0] - 1] + token.end[1])
        for token in tokenize.generate_tokens(io.StringIO(source).readline) if token.type == tokenize.NAME
    ]
    names.other.add("_")
    return names


def _python_body(source: str) -> list[ast.stmt]:
    body = ast.parse(source).body
    start = 0
    for statement in body:
        match statement:
            case ast.Expr(value=ast.Constant(value=str())) | ast.ImportFrom(module="__future__"):
                start += 1
            case _:
                break
    return body[start:]


def _first_line(statement: ast.stmt) -> int:
    match statement:
        case ast.FunctionDef() | ast.AsyncFunctionDef() | ast.ClassDef():
            return min([statement.lineno, *(decorator.lineno for decorator in statement.decorator_list)])
    return statement.lineno


def _python_block(source: str) -> str:
    body = _python_body(source)
    if not body:
        return source
    quoted = {
        line for statement in body for node in ast.walk(statement)
        if isinstance(node, ast.JoinedStr)
        or isinstance(node, ast.Constant) and isinstance(node.value, (str, bytes))
        for line in range(node.lineno + 1, (node.end_lineno or node.lineno) + 1)
    }
    first = _first_line(body[0])
    lines = source.splitlines(keepends=True)
    return "".join((
        *lines[:first - 1], "if True:\n",
        *(line if number in quoted or not line.strip() else f"    {line}"
          for number, line in enumerate(lines[first - 1:], first)),
    ))


def _spaced(source: str, statements: Iterable[_Span]) -> str:
    """Add an empty line after each statement, given by its first and last line."""
    spans = list(statements)
    inside = {line for first, last in spans for line in range(first, last)}
    ends = {last for _first, last in spans} - inside
    return "".join(
        f"{line.removesuffix("\n")}\n\n" if number in ends else line
        for number, line in enumerate(source.splitlines(keepends=True), 1)
    )


def _python_layout(source: str) -> str:
    return _spaced(source, (
        (_first_line(statement), statement.end_lineno or statement.lineno)
        for statement in ast.parse(source).body
    ))


_LISP_TOKEN = re.compile(
    r"""(?P<skip>\s+|;[^\n]*)|(?P<data>"(?:\\.|[^"\\])*"|\?(?:\\.|.)[^\s()\[\]"';`,]*)"""
    r"""|(?P<quote>\#?'|`|,@?)|(?P<open>[(\[])|(?P<close>[)\]])|(?P<atom>(?:\\.|[^\s()\[\]"';`,])+)""",
    re.DOTALL,
)
_LISP_PARAMETERS = {
    "lambda": 1,
    **dict.fromkeys(("cl-defgeneric", "cl-defmacro", "cl-defmethod", "cl-defsubst", "cl-defun"), 2),
    **dict.fromkeys(("defmacro", "defsubst", "defun"), 2),
}


def _lisp_forms(source: str) -> list[_LispForm]:
    """Read the top-level forms, each list starting with its opening token and ending with its closing one."""
    stack: list[list[_LispForm]] = [[]]
    for token in _LISP_TOKEN.finditer(source):
        match token.lastgroup:
            case "skip":
                continue
            case "open":
                stack.append([token])
            case "close":
                closed = stack.pop()
                closed.append(token)
                stack[-1].append(closed)
            case _:
                stack[-1].append(token)
    return stack[0]


def _lisp_atoms(form: _LispForm) -> Iterator[str]:
    if isinstance(form, list):
        for child in form[1:-1]:
            yield from _lisp_atoms(child)
    elif form.lastgroup == "atom":
        yield form[0]


class _LispScope:
    """Sort the symbols of a source into those a form around them binds and all others."""

    def __init__(self, names: _Names) -> None:
        self.names = names

    def _bind(self, target: _LispForm) -> set[str]:
        """Return the symbols TARGET binds, without the hyphenated ones, which may be dynamic."""
        bound = {name for name in _lisp_atoms(target) if re.fullmatch(r"[a-z]\w*", name)} - {"nil", "t"}
        self.names.local |= bound
        return bound

    def parameters(self, form: _LispForm) -> set[str]:
        """Bind the plain parameters of a function, and the first symbol of each typed or defaulted one."""
        bound: set[str] = set()
        for item in form[1:-1] if isinstance(form, list) else []:
            bound |= self._bind(item[1] if isinstance(item, list) else item)
            if isinstance(item, list):
                self.scan(item[2:-1], bound)
        return bound

    def _let(self, form: list[_LispForm], env: set[str], *, sequential: bool) -> set[str]:
        inner = set(env)
        for item in form[1:-1]:
            if isinstance(item, list):
                self.scan(item[2:-1], inner if sequential else env)
                inner |= self._bind(item[1])
            else:
                inner |= self._bind(item)
        return inner

    def scan(self, forms: list[_LispForm], env: set[str]) -> None:
        """Record every symbol of FORMS, where ENV holds the names bound around them."""
        quoted = False
        for form in forms:
            if isinstance(form, list) and not quoted:
                self._scan_list(form, env)
            elif isinstance(form, list) or quoted:
                self.names.other.update(_lisp_atoms(form))
            else:
                self.names.other.update(set(_lisp_atoms(form)) - env)
            quoted = not isinstance(form, list) and form.lastgroup == "quote"

    def _scan_list(self, form: list[_LispForm], env: set[str]) -> None:
        head = next(_lisp_atoms(form[1]), "") if len(form) > 2 and not isinstance(form[1], list) else ""
        self.names.other.add(head)
        match head, form[2:-1]:
            case "let" | "let*", [list(bindings), *body]:
                self.scan(body, self._let(bindings, env, sequential=head == "let*"))
            case "dolist" | "dotimes", [[_, variable, *values, _], *body]:
                self.scan(values, env)
                self.scan(body, env | self._bind(variable))
            case "condition-case", [variable, guarded, *handlers]:
                self.scan([guarded], env)
                self.scan(handlers, env | self._bind(variable))
            case _, rest if (place := _LISP_PARAMETERS.get(head)) and len(rest) >= place:
                self.names.other.update(name for item in rest[:place - 1] for name in _lisp_atoms(item))
                self.scan(rest[place:], env | self.parameters(rest[place - 1]))
            case _, rest:
                self.scan(rest if head else form[1:-1], env)


def _lisp_names(source: str) -> _Names:
    names = _Names()
    _LispScope(names).scan(_lisp_forms(source), set())
    names.spans = [token.span() for token in _LISP_TOKEN.finditer(source) if token.lastgroup == "atom"]
    return names


def _lisp_spans(source: str) -> list[_Span]:
    spans: list[_Span] = []
    for form in _lisp_forms(source):
        first, last = (form[0], form[-1]) if isinstance(form, list) else (form, form)
        assert not isinstance(first, list) and not isinstance(last, list)
        spans.append((first.start(), last.end()))
    return spans


def _lisp_block(source: str) -> str:
    spans = _lisp_spans(source)
    if not spans:
        return source
    start, end = spans[0][0], spans[-1][1]
    return f"{source[:start]}(progn\n{source[start:end]}\n){source[end:]}"


def _lisp_layout(source: str) -> str:
    return _spaced(source, (
        (source.count("\n", 0, start) + 1, source.count("\n", 0, end) + 1)
        for start, end in _lisp_spans(source)
    ))


def _shell_nodes(node: JsonValue, *, function: bool = False) -> Iterator[tuple[dict[str, JsonValue], bool]]:
    """Yield each syntax node and whether it stands in a function."""
    if isinstance(node, dict):
        yield node, function
        function = function or node.get("Type") == "FuncDecl"
    children = node.values() if isinstance(node, dict) else node if isinstance(node, list) else ()
    for child in children:
        yield from _shell_nodes(child, function=function)


@cache
def _shell_tree(source: str) -> dict[str, JsonValue]:
    return shell_syntax.parse_shell(source.encode("utf-8"), "script.sh", lambda _node: {})


def _shell_names(source: str) -> _Names:
    names = _Names()
    variables: set[int] = set()
    for node, function in _shell_nodes(_shell_tree(source)):
        match node:
            case {"Type": "DeclClause", "Variant": {"Value": "local"}, "Args": list(arguments)}:
                for argument in arguments:
                    match argument:
                        case {"Name": {"Value": str(name)}}:
                            names.local.add(name)
        match node:
            case {"Type": "FuncDecl"}:
                continue
            case {"Param": {"Pos": {"Offset": int(offset)}}} | {"Name": {"Pos": {"Offset": int(offset)}}}:
                if function:
                    variables.add(offset)
    content = source.encode("utf-8")
    for word in re.finditer(rb"[A-Za-z_]\w*", content):
        if word.start() not in variables:
            names.other.add(word[0].decode())
        start = len(content[:word.start()].decode("utf-8"))
        names.spans.append((start, start + len(word[0])))
    return names


def _shell_lines(source: str) -> list[_Span]:
    lines: list[_Span] = []
    statements = _shell_tree(source).get("Stmts")
    for statement in statements if isinstance(statements, list) else []:
        match statement:
            case {"Pos": {"Line": int(first)}, "End": {"Line": int(last)}}:
                lines.append((first, last))
    return lines


def _shell_block(source: str) -> str:
    if not _shell_lines(source):
        return source
    lines = source.splitlines(keepends=True)
    first = 1 if source.startswith("#!") else 0
    return "".join((*lines[:first], "{\n", *lines[first:], "\n}\n"))


def _shell_layout(source: str) -> str:
    return _spaced(source, _shell_lines(source))


def _no_names(_source: str) -> _Names:
    return _Names()


def _unchanged(source: str) -> str:
    return source


def _padded(source: str) -> str:
    return f"\n{source}\n"


@dataclass(frozen=True)
class _Language:
    """State how one language wraps code in a block, spaces it out and names its local variables."""

    block: Rewriter
    layout: Rewriter
    names: Callable[[str], _Names]


_LANGUAGES: dict[str, _Language] = {
    SourceLanguage.PYTHON: _Language(_python_block, _python_layout, _python_names),
    SourceLanguage.LISP: _Language(_lisp_block, _lisp_layout, _lisp_names),
    SourceLanguage.BASH: _Language(_shell_block, _shell_layout, _shell_names),
    SourceLanguage.MAKE: _Language(lambda source: f"ifeq (1,1)\n{source}\nendif\n", _padded, _no_names),
    **dict.fromkeys(
        (SourceLanguage.TOML, SourceLanguage.YAML, SourceLanguage.MARKDOWN),
        _Language(_unchanged, _padded, _no_names),
    ),
}


def _rename(names: dict[str, _Names], files: dict[str, str]) -> dict[str, str]:
    """Add an underscore to each name that every file binds only locally."""
    taken = {files[path][start:end] for path, found in names.items() for start, end in found.spans}
    local = {name for found in names.values() for name in found.local}
    renamed: dict[str, str] = {}
    for name in local - {name for found in names.values() for name in found.other}:
        fresh = f"{name}_"
        while fresh in taken:
            fresh += "_"
        renamed[name] = fresh
    result = dict(files)
    for path, found in names.items():
        for start, end in sorted(found.spans, reverse=True):
            source = result[path]
            result[path] = source[:start] + renamed.get(source[start:end], source[start:end]) + source[end:]
    return result


type _History = tuple[tuple[str, dict[str, str]], ...]


def rewrites(commits: _History) -> Iterator[_History]:
    """Change the names and layout, wrapping sources with a common prefix separately.

    A repeated block header would extend the identical text at the start of two files.
    """
    layouts: list[tuple[str, dict[str, str]]] = []
    blocks: dict[str, Rewriter] = {}
    groups: dict[str, int] = {}
    for message, files in commits:
        languages = {
            path: _LANGUAGES[key] for path, text in files.items()
            if path != "quality-gate.toml"
            and (key := Source.of_blob(path, text.encode()).language) in _LANGUAGES
        }
        renamed = _rename({path: language.names(files[path]) for path, language in languages.items()}, files)
        spaced = {path: language.layout(renamed[path]) for path, language in languages.items()}
        prefixes: dict[str, int] = {}
        for path, content in spaced.items():
            block = languages[path].block
            if block is not _unchanged:
                blocks[path] = block
                prefix = next(
                    (line for line in content.splitlines()
                     if line.strip() and not line.startswith(("#", ";"))),
                    path,
                )
                groups.setdefault(path, prefixes.get(prefix, 0))
                prefixes[prefix] = groups[path] + 1
        layouts.append((message, files | spaced))
    for group in {0, *groups.values()}:
        yield tuple(
            (message, {
                path: blocks[path](text) if groups.get(path) == group else text
                for path, text in files.items()
            }) for message, files in layouts
        )
