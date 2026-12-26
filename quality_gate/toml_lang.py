"""Find comments in TOML documents."""
from __future__ import annotations

import re
from pathlib import Path

from .comments import CommentSource, Finding, ReadError, read_files


_TOML_TOKENS = re.compile(
    r'"""(?:[^"\\]|\\[\s\S]|"(?!""))*"{3,5}'
    r"|'''(?:[^']|'(?!''))*'{3,5}"
    r'|"(?:[^"\\\n]|\\.)*"'
    r"|'[^'\n]*'"
    r"|(?P<comment>#[^\n]*)"
)


def _toml_comments(source: Path, path: str) -> list[Finding]:
    text = source.read_text(encoding="utf-8")
    findings = []
    line, offset = 1, 0
    for token in _TOML_TOKENS.finditer(text):
        line += text.count("\n", offset, token.start())
        if token.group("comment") is not None:
            findings.append(Finding.from_text(path, line, token[0]))
        offset = token.start()
    return findings


def measure_comments(context: CommentSource, files: list[str]) -> tuple[list[Finding], list[ReadError]]:
    """Report comments recognized by the TOML lexer across the selected files."""
    return read_files(context.root, files, _toml_comments)
