"""Find machine-specific and checkout-escaping paths in inventoried text.

The home-root pattern follows conventional Unix and macOS home directory layouts.
"""
from __future__ import annotations

import os
import re
import sys
from collections import deque
from collections.abc import Iterable, Iterator
from pathlib import Path, PurePosixPath

from . import static_findings
from .guidance import AdapterGuidance
from .adapter_core import AdapterContext, AdapterDescriptor, ProfileRule, adapter_selection, CatalogRule
from .files import Repository
from .gate_result import CheckResult, ResultField
from .policy import ConfigError, GateError, Layer, ParsedSpec, RawTable
from .ratchet import FindingResult

_HOME_PATH = re.compile(r"^/(?:home/[^/]+|Users/[^/]+|root)(?:/|$)")
_LINK_LIMIT = 40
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


def _physical_parts(root: Path, parts: Iterable[str]) -> Iterator[str]:
    pending = deque(parts)
    walked: list[str] = []
    links = _LINK_LIMIT
    while pending:
        part = pending.popleft()
        if links and os.path.islink(link := root.joinpath(*walked, part)):
            links -= 1
            pending.extendleft(reversed(PurePosixPath(os.readlink(link)).parts))
            continue
        yield part
        if part == "..":
            del walked[-1:]
        else:
            walked.append(part)


def _climbs_out(root: Path, parts: Iterable[str]) -> bool:
    depth = 0
    for part in _physical_parts(root, parts):
        depth += -1 if part == ".." else 1
        if depth < 0 or part.startswith("/"):
            return True
    return False


def _violates_scope(root: Path, relative: str, literal: str) -> bool:
    if literal.startswith("/"):
        return _HOME_PATH.match(str(PurePosixPath("/" + literal.lstrip("/")))) is not None
    if literal.startswith(("~", "$")) or ".." not in literal.split("/"):
        return False
    return _climbs_out(root, (*PurePosixPath(relative).parent.parts, *PurePosixPath(literal).parts))


def _lines_with_paths(text: str) -> Iterator[tuple[int, str]]:
    for line, content in enumerate(text.split("\n"), 1):
        yield from ((line, literal) for literal in dict.fromkeys(_literals(content)))


def _file_occurrences(root: Path, relative: str) -> Iterator[static_findings.Occurrence]:
    raw = Repository(root).read(relative)
    if raw is None or b"\x00" in raw:
        return
    for line, literal in _lines_with_paths(raw.decode("utf-8", "surrogateescape")):
        if _violates_scope(root, relative, literal):
            yield static_findings.Occurrence.from_line(
                relative, line, literal,
                {ResultField.PATH: relative, ResultField.LINE: line, "literal": literal},
                rule=f"{ADAPTER.name}/path-scope",
            )


def _measure(context: AdapterContext, selected: list[str]) -> list[static_findings.Occurrence]:
    return [
        occurrence
        for relative in selected
        for occurrence in _file_occurrences(context.root, relative)
    ]


def _report_exempt_files(context: AdapterContext, selected_classes: list[str]) -> None:
    for relative in sorted(context.inventory_files):
        name = context.classes[relative]
        if name not in selected_classes:
            print(
                f"{context.prefix}: {relative}: not measured (class {name!r} is not selected)",
                file=sys.stderr,
            )


def _run_path_scope(context: AdapterContext) -> CheckResult:
    _spec, run, selected, selected_classes = adapter_selection(context)
    _report_exempt_files(context, selected_classes)
    try:
        occurrences = _measure(context, selected)
    except GateError as error:
        if isinstance(error, ConfigError):
            return run.misconfigured(error)
        return run.failed(error)
    for row in occurrences:
        print(
            f"{context.prefix}: {row.rule}: {row.locations[0]}: {row.identity!r}: expected {_EXPECTED}",
            file=sys.stderr,
        )
    findings = [
        FindingResult(
            subject=row.subject, value=row.value, threshold=0,
            blocking=True, location=row.location,
            measurement=row.measurement, locations=row.locations,
            rule=row.rule,
        )
        for row in static_findings.aggregate("path-scope", occurrences)
    ]
    outcome, reason = ("fail", f"{len(findings)} path scope findings") if findings else ("pass", None)
    return run.result(outcome, findings=findings, reason=reason)


ADAPTER = AdapterDescriptor(
    "path_scope",
    (),
    _parse_spec,
    _run_path_scope,
    location_coverage="complete",
    runs_suite=False,
    judges_tests=False,
    judges_non_code=True,
    measures="tree",
    profile_rule=ProfileRule(0, required=True, repository_wide=True, coverage_priority=19),
    layer=Layer.DETAIL,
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
    rules=CatalogRule.catalog((), "path-scope"),
)
