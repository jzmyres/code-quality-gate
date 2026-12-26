"""Find comments in YAML documents."""
from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path

from .comments import CommentSource, Finding, ReadError, read_files


_YAML_BLOCK_HEADER = re.compile(r"[|>](?:([1-9])[+-]?|[+-]([1-9])?)?(?=[ \t]|$)")
_YAML_DOCUMENT_MARKER = re.compile(r"(?:---|\.\.\.)(?=[ \t]|$)")
_YAML_PROPERTY = re.compile(r"![^ \t]*|&[^ \t,\[\]{}]+")
_YAML_QUOTES = {
    "'": re.compile(r"(?:[^']|'')*(')?"),
    '"': re.compile(r'(?:[^"\\]|\\.)*(")?\\?'),
}
_YAML_PLAIN = re.compile(r"(?:[^#:]+|:(?![ \t]|$)|(?<![ \t])#)+")
_YAML_FLOW_PLAIN = re.compile(r"(?:[^#:,\[\]{}]+|:(?![ \t,\[\]{}]|$)|(?<![ \t])#)+")


@dataclass
class _YamlBlock:
    minimum: int
    inferred: bool

    def contains(self, line: str) -> bool:
        if not line.strip(" \t"):
            return True
        indent = len(line) - len(line.lstrip(" "))
        if indent < self.minimum:
            return False
        if self.inferred:
            self.minimum = indent
            self.inferred = False
        return True


@dataclass
class _YamlComments:
    block: _YamlBlock | None = None
    quote: str | None = None
    flow_depth: int = 0
    plain_parent: int | None = None

    def _quoted_end(self, line: str, start: int) -> int:
        assert self.quote is not None
        token = _YAML_QUOTES[self.quote].match(line, start)
        assert token is not None
        if token[1]:
            self.quote = None
        return token.end()

    def _plain_end(self, line: str, start: int) -> int:
        pattern = _YAML_FLOW_PLAIN if self.flow_depth else _YAML_PLAIN
        token = pattern.match(line, start)
        return token.end() if token else start

    def _continues_plain(self, line: str, indent: int) -> bool:
        if self.plain_parent is None or line[indent:indent + 1] == "#":
            return False
        return bool(self.flow_depth) or indent > self.plain_parent

    def _start(self, line: str, indent: int) -> int:
        if self.quote is not None:
            return self._quoted_end(line, 0)
        if not indent and (marker := _YAML_DOCUMENT_MARKER.match(line)):
            return marker.end()
        if self._continues_plain(line, indent):
            return self._plain_end(line, indent)
        return indent

    def _set_block(self, header: re.Match[str], parent: int) -> None:
        width = header[1] or header[2]
        self.block = _YamlBlock(parent + int(width or "1"), inferred=width is None)

    def _separator(self, line: str, start: int) -> bool:
        char = line[start]
        following = line[start + 1:start + 2]
        return char in "-?:" and (following in ("", " ", "\t") or (char == ":" and self.flow_depth > 0))

    def scan(self, line: str) -> int | None:
        if self.block is not None and self.block.contains(line):
            return None
        self.block = None
        indent = len(line) - len(line.lstrip(" "))
        start = self._start(line, indent)
        if line.strip(" \t") and start == indent:
            self.plain_parent = None
        return self._scan_line(line, start, indent)

    def _scan_line(self, line: str, start: int, indent: int) -> int | None:
        parent = node = indent
        while start < len(line):
            char = line[start]
            if char in " \t":
                start += 1
            elif char == "#":
                self.plain_parent = None
                return start
            elif self._separator(line, start):
                parent = start if char == "-" else node
                start += 1
                node = len(line) - len(line[start:].lstrip(" \t"))
                self.plain_parent = None
            else:
                start = self._node_end(line, start, parent)
        return None

    def _node_end(self, line: str, start: int, parent: int) -> int:
        char = line[start]
        if char in _YAML_QUOTES:
            self.quote = char
            return self._quoted_end(line, start + 1)
        if char in "[{]},":
            self.flow_depth = max(0, self.flow_depth + (char in "[{") - (char in "]}"))
            self.plain_parent = None
            return start + 1
        if prop := _YAML_PROPERTY.match(line, start):
            return prop.end()
        if not self.flow_depth and (header := _YAML_BLOCK_HEADER.match(line, start)):
            self._set_block(header, parent)
            return header.end()
        self.plain_parent = parent
        return self._plain_end(line, start)


def _yaml_comments(source: Path, path: str) -> list[Finding]:
    findings = []
    scanner = _YamlComments()
    for number, line in enumerate(source.read_text(encoding="utf-8-sig").split("\n"), 1):
        if (start := scanner.scan(line)) is not None:
            findings.append(Finding.from_text(path, number, line[start:]))
    return findings


def measure_comments(context: CommentSource, files: list[str]) -> tuple[list[Finding], list[ReadError]]:
    """Report YAML comments outside plain, quoted, and block scalar content."""
    return read_files(context.root, files, _yaml_comments)
