"""Find machine-specific and checkout-escaping paths in inventoried text.

The home-root pattern follows conventional Unix and macOS home directory layouts.
"""
from __future__ import annotations

import re
import sys
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path

from . import policy
from .adapter_core import AdapterContext, AdapterDescriptor, PreflightPart, adapter_selection
from .files import Diff, DiffBaseOverride, diff_lines, read_regular
from .gate_result import LINE_FIELD, PATH_FIELD, CheckResult, check_result, configuration_error, ratchet_error
from .policy import ConfigError, GateError, ParsedSpec, RawTable, optional_string_list
from .ratchet import Location

_HOME_PATH = re.compile(r"^/(?:home/[^/]+|Users/[^/]+|root)(?:/|$)")
_SYSTEM_PATHS = frozenset(Path("/") / name for name in ("dev/null", "bin/sh", "usr/bin/env", "tmp"))
_TOKEN = re.compile(
    r"""(?<![\w+.-])[A-Za-z][A-Za-z0-9+.-]*://[^\s"'\x60<>]*"""
    r"""|(?P<quote>["'\x60])(?P<quoted>(?:/|[\w.+-]+/)[^"'\x60\n\\]*)(?P=quote)"""
    r"""|(?<![\w./~${}\\+@%-])(?P<bare>[\w.~$+@%-]*/[\w./~$+@%-]*)"""
)
_EXPECTED = "a path relative to the checkout, or a location from $HOME, XDG or a named variable"


@dataclass(frozen=True)
class _PathScopeSpec:
    test_classes: frozenset[str]


def _parse_spec(raw: RawTable, _root: Path, path: Path, key: str) -> ParsedSpec:
    classes = optional_string_list(raw, "test_classes", path, f"{key}.test_classes")
    return ParsedSpec(_PathScopeSpec(frozenset(classes)), "path-scope/1", ("static",), threshold=0)


def _literals(text: str) -> Iterator[str]:
    for match in _TOKEN.finditer(text):
        quoted = match["quoted"]
        if quoted is not None:
            yield quoted
        elif (bare := match["bare"]) is not None:
            yield bare


def _absolute_violation(root: Path, literal: str, *, test_file: bool) -> bool:
    path = Path("/" + literal.lstrip("/"))
    if path in _SYSTEM_PATHS:
        return False
    return path.is_relative_to(root) or (not test_file and _HOME_PATH.match(str(path)) is not None)


def _violates_scope(root: Path, relative: str, literal: str, *, test_file: bool) -> bool:
    if literal.startswith("/"):
        return _absolute_violation(root, literal, test_file=test_file)
    if test_file or literal.startswith(("~", "$")) or ".." not in literal.split("/"):
        return False
    return not (root / relative).parent.joinpath(literal).resolve().is_relative_to(root)


def _lines_with_paths(text: str, added: frozenset[int] | None) -> Iterator[tuple[int, str]]:
    for line, content in enumerate(text.split("\n"), 1):
        if added is None or line in added:
            yield from ((line, literal) for literal in _literals(content))


def _file_findings(
    root: Path, relative: str, added: frozenset[int] | None, *, test_file: bool,
) -> Iterator[RawTable]:
    raw = read_regular(root, relative)
    if raw is None or b"\x00" in raw:
        return
    for line, literal in _lines_with_paths(raw.decode("utf-8", "surrogateescape"), added):
        if _violates_scope(root, relative, literal, test_file=test_file):
            message = f"{relative}:{line}: {literal!r}: expected {_EXPECTED}"
            yield {
                PATH_FIELD: relative, LINE_FIELD: line, "literal": literal, "message": message,
                "locations": [Location(relative, line, line).to_json()],
            }


def _findings(
    context: AdapterContext, selected: list[str], test_classes: frozenset[str], diff: Diff | None,
) -> Iterator[RawTable]:
    root = context.root.resolve()
    for relative in selected:
        if diff is None or relative in diff.whole:
            added = None
        elif not (added := diff.added.get(relative)):
            continue
        yield from _file_findings(root, relative, added, test_file=context.classes[relative] in test_classes)


def _measure(context: AdapterContext, selected: list[str], test_classes: frozenset[str]) -> list[RawTable]:
    if unknown := test_classes.difference(context.config.classes):
        raise policy.config_error(
            context.config.path, f"checks.{context.check.id}.test_classes",
            "a list of declared class names", f"unknown classes {sorted(unknown)!r}",
        )
    choice = context.base_override or DiffBaseOverride()
    if choice.error is not None:
        raise choice.error
    diff = None if choice.base is None else diff_lines(context.root, choice.base.commit, resolved=choice)
    return list(_findings(context, selected, test_classes, diff))


def _run_path_scope(context: AdapterContext) -> CheckResult:
    spec, start, selected, _classes = adapter_selection(context)
    assert isinstance(spec, _PathScopeSpec)
    check = context.check
    try:
        findings = _measure(context, selected, spec.test_classes)
    except ConfigError as error:
        return configuration_error(check, start, context.prefix, error)
    except GateError as error:
        return ratchet_error(check, start, context.prefix, error)
    for finding in findings:
        print(f"{context.prefix}: {finding['message']}", file=sys.stderr)
    outcome, reason = ("fail", f"{len(findings)} path scope findings") if findings else ("pass", None)
    return check_result(check, start, outcome, findings=findings, reason=reason)


ADAPTER = AdapterDescriptor(
    policy.AdapterName.PATH_SCOPE,
    ("test_classes",),
    _parse_spec,
    _run_path_scope,
    location_coverage="complete",
    runs_suite=False,
    measures="tree",
    preflight=PreflightPart.WHOLE,
    layer=policy.DETAIL_LAYER,
)
