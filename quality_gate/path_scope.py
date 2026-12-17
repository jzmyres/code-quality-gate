"""Find machine-specific and checkout-escaping paths in inventoried text.

The home-root pattern follows conventional Unix and macOS home directory layouts.
"""
from __future__ import annotations

import re
import sys
from collections.abc import Iterator
from pathlib import Path

from . import policy, shape, static_findings
from .guidance import AdapterGuidance
from .adapter_core import AdapterContext, AdapterDescriptor, ProfileRule, adapter_selection
from .adapter_core import CatalogRule
from .files import DiffBaseOverride, read_regular
from .gate_result import LINE_FIELD, PATH_FIELD, CheckResult, check_result, configuration_error, ratchet_error
from .policy import ConfigError, GateError, ParsedSpec, RawTable
from .ratchet import FindingResult

_HOME_PATH = re.compile(r"^/(?:home/[^/]+|Users/[^/]+|root)(?:/|$)")
_SYSTEM_PATHS = frozenset(Path("/") / name for name in ("dev/null", "bin/sh", "usr/bin/env", "tmp"))
_TOKEN = re.compile(
    r"""(?<![\w+.-])[A-Za-z][A-Za-z0-9+.-]*://[^\s"'\x60<>]*"""
    r"""|(?P<quote>["'\x60])(?P<quoted>(?:/|[\w.+-]+/)[^"'\x60\n\\]*)(?P=quote)"""
    r"""|(?<![\w./~${}\\+@%-])(?P<bare>[\w.~$+@%-]*/[\w./~$+@%-]*)"""
)
_EXPECTED = "a path relative to the checkout, or a location from $HOME, XDG or a named variable"


def _parse_spec(_raw: RawTable, _root: Path, _path: Path, _key: str) -> ParsedSpec:
    return ParsedSpec(None, "path-scope/1", ("static",), threshold=0)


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
                rule=f"{ADAPTER.name}/path-scope",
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


def _measure(context: AdapterContext, selected: list[str]) -> list[static_findings.Occurrence]:
    choice = context.base_override or DiffBaseOverride()
    if choice.error is not None:
        raise choice.error
    diff = None if choice.base is None else shape.diff_lines(context.root, choice.base.commit)
    return list(_occurrences(context, selected, policy.test_class_names(context.config), diff))


def _report_exempt_files(context: AdapterContext, selected_classes: list[str]) -> None:
    for relative in sorted(context.inventory_files):
        name = context.classes[relative]
        if name not in selected_classes:
            print(
                f"{context.prefix}: {relative}: not measured (class {name!r} is not selected)",
                file=sys.stderr,
            )


def _run_path_scope(context: AdapterContext) -> CheckResult:
    _spec, start, selected, selected_classes = adapter_selection(context)
    check = context.check
    _report_exempt_files(context, selected_classes)
    try:
        occurrences = _measure(context, selected)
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
            subject=row.subject, value=row.value, threshold=0,
            blocking=True, location=row.location,
            measurement=row.measurement, locations=row.locations,
            rule=f"{ADAPTER.name}/path-scope",
        )
        for row in static_findings.aggregate("path-scope", occurrences)
    ]
    outcome, reason = ("fail", f"{len(findings)} path scope findings") if findings else ("pass", None)
    return check_result(check, start, outcome, findings=findings, reason=reason)


ADAPTER = AdapterDescriptor(
    "path_scope",
    (),
    _parse_spec,
    _run_path_scope,
    location_coverage="complete",
    runs_suite=False,
    judges_tests=True,
    judges_non_code=True,
    measures="tree",
    profile_rule=ProfileRule(0, required=True, repository_wide=True, coverage_priority=19),
    layer=policy.DETAIL_LAYER,
    guidance=AdapterGuidance(
        principle="Tracked files must work independently of anyone's home directory or checkout location.",
        fixes=(
            "Delete machine-specific paths and unused path settings.",
            "Resolve repository inputs relative to a known root or the owning file.",
            "Accept a caller-specific location as an explicit input when needed.",
        ),
        refused=(
            "Substituting a different user's or machine's absolute path.",
            "Obscuring a hard-coded location with string construction.",
        ),
    ),
    rules=(
        CatalogRule('path-scope', ()),
    ),
)
