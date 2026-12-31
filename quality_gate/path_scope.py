"""Find machine-specific and checkout-escaping paths in inventoried text.

The home-root pattern follows conventional Unix and macOS home directory layouts.
"""
from __future__ import annotations

import os
import re
from collections.abc import Iterator
from pathlib import Path, PurePosixPath

from . import static_findings
from .guidance import AdapterGuidance
from .adapter_core import AdapterContext, AdapterDescriptor, ProfileRule, adapter_selection, CatalogRule
from .files import Repository
from .gate_result import CheckResult, ResultField, measurement_payload
from .policy import ConfigError, GateError, Layer, ParsedSpec, RawTable
from .thresholds import FindingResult

_HOME_PATH = re.compile(r"^/(?:home/[^/]+|Users/[^/]+|root)(?:/|$)")
_SCOPE_HINT = re.compile(r"\.\.|home/|Users/|root")
_TOKEN = re.compile(
    r"""(?<![\w+.-])[A-Za-z][A-Za-z0-9+.-]*://[^\s"'\x60<>]*"""
    r"""|(?P<quote>["'\x60])(?P<quoted>(?:/|[\w.+-]+/)[^"'\x60\n\\]*)(?P=quote)"""
    r"""|(?<![\w./~${}\\+@%-])(?P<bare>[\w.~$+@%-]*/[\w./~$+@%-]*)"""
)
_EXPECTED = "a path relative to the checkout, or a location from $HOME, XDG or a named variable"


def _parse_spec(_raw: RawTable, _root: Path, _path: Path, _key: str) -> ParsedSpec:
    return ParsedSpec(None, "path-scope/1", ("static",), threshold=0)


def _follow_link(path: Path, resolved: dict[Path, Path | None], pending: list[str | Path]) -> Path:
    if path in resolved:
        destination = resolved[path]
        if destination is None:
            raise GateError(f"{path}: symlink cycle while checking path scope")
        return destination
    if not os.path.islink(path):
        return path
    resolved[path] = None
    pending.append(path)
    pending.extend(reversed(path.readlink().parts))
    return path.parent


def _climbs_out(root: Path, path: PurePosixPath) -> bool:
    current = root
    resolved: dict[Path, Path | None] = {}
    pending: list[str | Path] = list(reversed(path.parts))
    while pending:
        part = pending.pop()
        if isinstance(part, Path):
            resolved[part] = current
        elif part == "..":
            if current == root:
                return True
            current = current.parent
        elif part.startswith("/"):
            return True
        else:
            current = _follow_link(current / part, resolved, pending)
    return False


def _violates_scope(root: Path, relative: str, literal: str) -> bool:
    if literal.startswith("/"):
        return _HOME_PATH.match(str(PurePosixPath("/" + literal.lstrip("/")))) is not None
    if literal.startswith(("~", "$")) or ".." not in literal.split("/"):
        return False
    return _climbs_out(root, PurePosixPath(relative).parent / literal)


def _lines_with_paths(text: str) -> Iterator[tuple[int, str]]:
    if "/" not in text or _SCOPE_HINT.search(text) is None:
        return
    for line, content in enumerate(text.split("\n"), 1):
        if "/" not in content or _SCOPE_HINT.search(content) is None:
            continue
        literals: list[str] = []
        for match in _TOKEN.finditer(content):
            quoted = match["quoted"]
            if quoted is not None:
                literals.append(quoted)
            elif (bare := match["bare"]) is not None:
                literals.append(bare)
        yield from ((line, literal) for literal in dict.fromkeys(literals))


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


def _exempt_files(context: AdapterContext, selected_classes: list[str]) -> dict[str, list[str]]:
    exempt: dict[str, list[str]] = {}
    for relative in sorted(context.inventory_files):
        name = context.classes.get(relative)
        if name is not None and name not in selected_classes:
            exempt.setdefault(f"class {name!r} is not selected", []).append(relative)
    return exempt


def _record_left_out(result: CheckResult, left_out: dict[str, list[str]]) -> None:
    for reason, paths in left_out.items():
        if paths:
            result.record_gap(reason, len(paths), source="left_out", excluded=True)


def _run_path_scope(context: AdapterContext) -> CheckResult:
    _spec, run, selected, selected_classes = adapter_selection(context)
    left_out = _exempt_files(context, selected_classes)
    try:
        occurrences = _measure(context, selected)
    except GateError as error:
        result = run.misconfigured(error) if isinstance(error, ConfigError) else run.failed(error)
        result.measurement = measurement_payload({"left_out": left_out})
        _record_left_out(result, left_out)
        return result
    findings = []
    for row in static_findings.aggregate("path-scope", occurrences):
        assert row.measurement is not None
        literal = row.measurement["literal"]
        findings.append(FindingResult(
            subject=row.subject, value=row.value, threshold=0,
            blocking=True, location=row.location,
            measurement=row.measurement, locations=row.locations,
            rule=row.rule,
            message=f"{literal!r}: expected {_EXPECTED}",
        ))
    outcome, reason = ("fail", f"{len(findings)} path scope findings") if findings else ("pass", None)
    result = run.result(
        outcome, findings=findings, reason=reason,
        measurement=measurement_payload({
            "files": len(selected),
            "left_out": left_out,
        }),
    )
    result.summary = f"{len(selected)} files measured"
    _record_left_out(result, left_out)
    return result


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
        limits=(
            'Test files and fixtures are listed as left out and are not scanned for paths.',
            'Only regular text files are scanned; binary files are not read for paths.',
            'Absolute paths outside the home roots are allowed, as are URLs with a scheme.',
            'The walk follows symlinks, and a cycle in a link target stops the check with an '
            'error naming the link.',
        ),
    ),
    rules=CatalogRule.catalog((), "path-scope"),
)
