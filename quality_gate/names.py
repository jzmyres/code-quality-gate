"""Evaluate binding names measured by the language drivers."""
from __future__ import annotations

from collections.abc import Callable
from dataclasses import asdict, dataclass, field
from functools import partial
from pathlib import Path, PurePosixPath

from . import comments, static_findings, thresholds
from .guidance import AdapterGuidance
from .adapter_core import (
    skip_language,
    AdapterContext,
    AdapterDescriptor,
    ProfileRule,
    adapter_selection,
    language_measurement,
    CatalogRule,
)
from .comments import CommentDriver, CommentSource
from .files import source_languages
from .gate_result import CheckResult, CheckRun, measurement_payload
from .policy import GateError, Layer, ParsedSpec, RawTable
from .runner import CheckDeadline

STANDARD_BANNED_NAMES = tuple("x tmp temp data obj res val ret foo bar baz l s".split())
STANDARD_MIN_NAME_LENGTH = 2


def _problem(name: str) -> tuple[str, str] | None:
    """Name the rule a binding's spelling breaks and the reason, ignoring its outer underscores."""
    spelling = name.strip("_")
    if name == "_":
        return None
    if spelling in STANDARD_BANNED_NAMES:
        return "banned", "banned name"
    if len(spelling) < STANDARD_MIN_NAME_LENGTH:
        return "min_length", f"expected at least {STANDARD_MIN_NAME_LENGTH} characters"
    return None


@dataclass(frozen=True)
class Binding:
    """Locate one spelling and distinguish Lisp globals that require a file prefix."""
    path: str
    line: int
    name: str
    global_symbol: bool = field(default=False, kw_only=True)


@dataclass(frozen=True, order=True)
class _Finding:
    path: str
    line: int
    name: str
    rule: str
    message: str


def _elisp_prefix(stem: str, name: str) -> tuple[str, str]:
    public = f"{stem}-"
    tail = name.removeprefix(public)
    private = tail.startswith(("-", "_")) or "--" in tail
    parts = tail.split("-")
    private |= not {"private", "internal"}.isdisjoint((parts[0], parts[-1]))
    return ("private_prefix", f"{stem}--") if private else ("file_prefix", public)


def _prefix_finding(binding: Binding) -> _Finding | None:
    path, line, name = binding.path, binding.line, binding.name
    if not binding.global_symbol:
        return None
    rule, expected = _elisp_prefix(PurePosixPath(path).stem, name)
    if not name.startswith(expected) or name == expected:
        return _Finding(path, line, name, rule, f"expected prefix {expected!r}")
    return None


def _findings(bindings: list[Binding]) -> list[_Finding]:
    found = {
        _Finding(binding.path, binding.line, binding.name, *broken)
        for binding in bindings if (broken := _problem(binding.name)) is not None
    }
    prefixes = {row for binding in bindings if (row := _prefix_finding(binding)) is not None}
    return sorted(found | prefixes)


def _run(
    context: AdapterContext, *, source: CommentSource,
    driver_for: Callable[[str | None], CommentDriver[CommentSource, Binding]],
) -> CheckResult:
    """Compare language binding evidence with naming constraints."""
    _, run, selected, _ = adapter_selection(context)
    files = source_languages(context.root, selected, context.classes)
    bindings, errors = comments.measure_languages(
        source, files, driver_for=driver_for, missing=skip_language,
    )
    if errors:
        return run.failed(GateError("\n".join(error.text for error in errors)))
    return _report(run, _findings(bindings))


def _report(run: CheckRun, findings: list[_Finding]) -> CheckResult:
    measurement = {
        "findings": [asdict(row) for row in findings],
        "not_measured": [],
    }
    occurrences = (
        static_findings.Occurrence(
            row.path, (row.name, row.rule), (thresholds.Location(row.path, row.line, row.line),), asdict(row),
            rule=f"{ADAPTER.name}/{row.rule}",
        )
        for row in findings
    )
    return run.judge(
        static_findings.aggregate(ADAPTER.name, occurrences), f"{len(findings)} naming findings measured",
        measurement_payload(measurement),
    )



def _names_spec(_raw: RawTable, _root: Path, _path: Path, _key: str) -> ParsedSpec:
    return ParsedSpec(None, "names/1", ("static",), threshold=0)


def _run_names(context: AdapterContext) -> CheckResult:
    driver_for: Callable[[str | None], comments.CommentDriver[comments.CommentSource, Binding]] = partial(
        language_measurement, context.language_drivers, ADAPTER.name,
    )
    return _run(
        context,
        source=comments.CommentSource(context.root, CheckDeadline.remaining, 30),
        driver_for=driver_for,
    )



ADAPTER = AdapterDescriptor(
    "names",
    (),
    _names_spec,
    _run_names,
    location_coverage="complete",
    runs_suite=False,
    judges_tests=True,
    judges_non_code=False,
    file_local=True,
    measures="tree",
    profile_rule=ProfileRule(0, "names", required=True, coverage_priority=12),
    layer=Layer.INTERFACE,
    guidance=AdapterGuidance(
        principle=(
            "Names should reveal a binding's role and follow the language's public and private conventions."
        ),
        fixes=(
            "Delete unused bindings.",
            "Rename vague or underspecified bindings for their domain role.",
            "Use the owning module's naming convention for public and private definitions.",
        ),
        refused=(
            "Padding a vague name to reach the required length.",
            "Using a spelling that hides private intent.",
        ),
        limits=(
            'Bash has no names reader, so shell files are not measured by this check.',
            'The Emacs Lisp file prefix rule applies only to global definitions; local '
            'bindings are measured for banned names and length only.',
            'Comprehension and loop index bindings and the discard name _ are exempt at their '
            'binding sites.',
            'Leading and trailing underscores do not count toward length or hide a banned name.',
        ),
    ),
    rules=CatalogRule.catalog(
        ("python", "lisp"), "banned", "min_length", "private_prefix", "file_prefix",
    ),
)
