"""Evaluate binding names measured by the language drivers."""
from __future__ import annotations

import sys
from collections.abc import Callable
from dataclasses import asdict, dataclass, field
from functools import partial
from pathlib import Path, PurePosixPath

from . import comments, policy, ratchet, static_findings
from .guidance import AdapterGuidance
from .adapter_core import (
    optional_driver,
    AdapterContext,
    AdapterDescriptor,
    ProfileRule,
    adapter_selection,
    language_measurement,
    catalog_rules,
)
from .comments import CommentDriver, CommentSource
from .files import partition_languages, source_languages
from .gate_result import CheckResult, RatchetRecord, finish_ratchet, measurement_payload, ratchet_error
from .policy import GateError, Model, ParsedSpec, RawTable
from .runner import remaining_budget

STANDARD_BANNED_NAMES = tuple("x tmp temp data obj res val ret foo bar baz l s".split())
STANDARD_MIN_NAME_LENGTH = 2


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


def _name_finding(binding: Binding, policy: Model.NamesPolicy) -> _Finding | None:
    path, line, name = binding.path, binding.line, binding.name
    if name == "_":
        return None
    spelling = name.strip("_")
    if not policy.banned.isdisjoint((name, spelling)):
        return _Finding(path, line, name, "banned", "banned name")
    if len(spelling) < policy.min_length:
        return _Finding(path, line, name, "min_length", f"expected at least {policy.min_length} characters")
    return None


def _findings(bindings: list[Binding], policy: Model.NamesPolicy) -> list[_Finding]:
    return sorted({
        row for binding in bindings
        for row in (_prefix_finding(binding), _name_finding(binding, policy))
        if row is not None
    })


def _collect(
    source: CommentSource, groups: dict[str | None, list[str]],
    driver_for: Callable[[str | None], CommentDriver[CommentSource, Binding]],
) -> tuple[list[Binding], list[str]]:
    bindings: list[Binding] = []
    errors: list[str] = []
    for language, paths in groups.items():
        driver = optional_driver(driver_for, language)
        if driver is None:
            continue
        rows, failures = driver(source, paths)
        bindings.extend(rows)
        errors.extend(failure.text for failure in failures)
    return bindings, errors


def _run(
    context: AdapterContext, *, source: CommentSource,
    driver_for: Callable[[str | None], CommentDriver[CommentSource, Binding]],
) -> CheckResult:
    """Compare language binding evidence with naming constraints."""
    _, start, selected, _ = adapter_selection(context)
    policy = context.config.names
    assert policy is not None
    files = source_languages(context.root, selected, context.classes)
    bindings, errors = _collect(source, partition_languages(files), driver_for)
    if errors:
        return ratchet_error(context.check, start, context.prefix, GateError("\n".join(errors)))
    return _report(context, start, _findings(bindings, policy))


def _report(context: AdapterContext, start: float, findings: list[_Finding]) -> CheckResult:
    for row in findings:
        print(f"{context.prefix}: {row.path}:{row.line}: {row.name!r}: {row.rule}: {row.message}",
              file=sys.stderr)
    measurement = {
        "findings": [asdict(row) for row in findings],
        "not_measured": [],
    }
    occurrences = (
        static_findings.Occurrence(
            row.path, (row.name, row.rule), (ratchet.Location(row.path, row.line, row.line),), asdict(row),
            rule=f"{ADAPTER.name}/{row.rule}",
        )
        for row in findings
    )
    return finish_ratchet(
        context.check,
        context.prefix,
        start,
        f"{len(findings)} naming findings measured",
        record=RatchetRecord(
            findings=static_findings.aggregate(ADAPTER.name, occurrences),
            measurement=measurement_payload(measurement),
        ),
    )



def _names_spec(_raw: RawTable, _root: Path, _path: Path, _key: str) -> ParsedSpec:
    return ParsedSpec(None, "names/1", ("static",), threshold=0)


def _run_names(context: AdapterContext) -> CheckResult:
    driver_for: Callable[[str | None], comments.CommentDriver[comments.CommentSource, Binding]] = partial(
        language_measurement, context.language_drivers, ADAPTER.name,
    )
    return _run(
        context,
        source=comments.CommentSource(context.root, remaining_budget, 30),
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
    layer=policy.Model.INTERFACE_LAYER,
    required_policy_table=policy.Model.NAMES_KEY,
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
    ),
    rules=catalog_rules(("python", "lisp"), "banned", "min_length", "private_prefix", "file_prefix"),
)
