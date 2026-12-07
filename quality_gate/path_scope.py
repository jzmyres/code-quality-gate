"""Find machine-specific and checkout-escaping paths in inventoried text.

The home-root pattern follows conventional Unix and macOS home directory layouts.
"""
from __future__ import annotations

import re
import sys
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path

from . import policy, shape, static_findings
from .adapter_core import AdapterContext, AdapterDescriptor, ProfileRule, adapter_selection
from .files import DiffBaseOverride, read_regular
from .gate_result import LINE_FIELD, PATH_FIELD, CheckResult, check_result, configuration_error, ratchet_error
from .policy import ConfigError, GateError, ParsedSpec, RawTable, optional_string_list
from .ratchet import FindingResult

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
            yield from ((line, literal) for literal in dict.fromkeys(_literals(content)))


def _file_occurrences(
    root: Path, relative: str, added: frozenset[int] | None, *, test_file: bool,
) -> Iterator[static_findings.Occurrence]:
    raw = read_regular(root, relative)
    if raw is None or b"\x00" in raw:
        return
    for line, literal in _lines_with_paths(raw.decode("utf-8", "surrogateescape"), added):
        if _violates_scope(root, relative, literal, test_file=test_file):
            yield static_findings.Occurrence.from_line(
                relative, line, literal, {PATH_FIELD: relative, LINE_FIELD: line, "literal": literal},
            )


def _occurrences(
    context: AdapterContext, selected: list[str], test_classes: frozenset[str], diff: shape.Diff | None,
) -> Iterator[static_findings.Occurrence]:
    root = context.root.resolve()
    for relative in selected:
        if diff is None or relative in diff.whole:
            added = None
        elif not (added := diff.added.get(relative)):
            continue
        yield from _file_occurrences(
            root, relative, added, test_file=context.classes[relative] in test_classes,
        )


def _measure(
    context: AdapterContext, selected: list[str], test_classes: frozenset[str],
) -> list[static_findings.Occurrence]:
    if unknown := test_classes.difference(context.config.classes):
        raise policy.config_error(
            context.config.path, f"checks.{context.check.id}.test_classes",
            "a list of declared class names", f"unknown classes {sorted(unknown)!r}",
        )
    choice = context.base_override or DiffBaseOverride()
    if choice.error is not None:
        raise choice.error
    diff = None if choice.base is None else shape.diff_lines(context.root, choice.base.commit)
    return list(_occurrences(context, selected, test_classes, diff))


def _run_path_scope(context: AdapterContext) -> CheckResult:
    spec, start, selected, _classes = adapter_selection(context)
    assert isinstance(spec, _PathScopeSpec)
    check = context.check
    try:
        occurrences = _measure(context, selected, spec.test_classes)
    except GateError as error:
        if isinstance(error, ConfigError):
            return configuration_error(check, start, context.prefix, error)
        return ratchet_error(check, start, context.prefix, error)
    for row in occurrences:
        print(
            f"{context.prefix}: {row.locations[0]}: {row.identity!r}: expected {_EXPECTED}",
            file=sys.stderr,
        )
    findings = [
        FindingResult(
            subject=row.subject, value=row.value, bound=None, threshold=0, baseline_reason=None,
            blocking=check.enforcement == "enforced", location=row.location,
            measurement=row.measurement, locations=row.locations,
        )
        for row in static_findings.aggregate("path-scope", occurrences)
    ]
    outcome, reason = ("fail", f"{len(findings)} path scope findings") if findings else ("pass", None)
    return check_result(check, start, outcome, findings=findings, reason=reason)


ADAPTER = AdapterDescriptor(
    "path_scope",
    ("test_classes",),
    _parse_spec,
    _run_path_scope,
    location_coverage="complete",
    runs_suite=False,
    measures="tree",
    profile_rule=ProfileRule(0, required=False, repository_wide=True),
    can_skip_empty_selection=lambda _context: True,
    layer=policy.DETAIL_LAYER,
)
