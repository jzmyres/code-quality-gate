"""Compare whole-tree measurements with the same gate on the judged base."""
from __future__ import annotations

import hashlib
import re
from collections.abc import Iterator
from functools import partial
from pathlib import Path

from . import ledger, shape
from .adapter_core import AdapterContext, AdapterDescriptor, CatalogRule, ProfileRule, occurrence_spec
from .fails_first import base_context, checkout_base
from .files import ReadRecord, Repository
from .gate_result import CheckResult, CheckRun, ResultField
from .guidance import AdapterGuidance
from .policy import CHECK_BUDGET_SECONDS, Layer
from .runner import Scratch, Workers
from .thresholds import Finding, Location

_parse = partial(occurrence_spec, metric_version="change/1")


def _versions(repository: Repository, revision: str) -> set[str]:
    """Collect both file names and content identities at the base."""
    rows = repository.records(["ls-tree", "-rz", revision], "endpoint files")
    return {value for row in rows for value in (row.partition("\t")[2], row.partition("\t")[0].split()[2])}


def _blob_ids(repository: Repository, paths: list[str]) -> Iterator[str]:
    """Compute the blob identities of the live inventory, including untracked files."""
    for path in paths:
        content = repository.read_input(path)
        if content is not None:
            payload = b"blob %d\0" % len(content) + content
            yield hashlib.sha1(payload, usedforsecurity=False).hexdigest()


def _temporary(context: AdapterContext, base: str) -> set[str]:
    """Discard paths and contents present at either endpoint."""
    repository = Repository(context.root)
    rows = repository.records(
        ["log", "--format=", "--raw", "-z", "--no-abbrev", "--no-renames", "-m", f"{base}..HEAD", "--"],
        "intermediate versions",
    )
    values: set[str] = set()
    for header, path in zip(rows[::2], rows[1::2], strict=True):
        _, mode, _, blob, _ = header.split()
        if mode.startswith("100"):
            values.update((path, blob))
    if not values:
        return set()
    endpoints = _versions(repository, base)
    endpoints.update(context.inventory_files)
    endpoints.update(_blob_ids(repository, context.inventory_files))
    transient = values - endpoints
    for value in tuple(transient):
        if re.fullmatch("[0-9a-f]{40}", value):
            blob_result = repository.run(["cat-file", "blob", value], "intermediate file")
            transient.add(hashlib.sha256(blob_result.stdout).hexdigest())
    return transient


def _sites(result: CheckResult) -> int:
    """Count each ledger site once, regardless of its path or line."""
    return sum(row.get("kind") == ledger.DYNAMIC_KIND for row in result.ledger)


def _usable(result: CheckResult) -> bool:
    """Recognize a verdict withheld solely because the reader recorded gaps."""
    if result.is_measured():
        return True
    note = (result.measurement or {}).get("working_tree", False)
    for row in result.ledger:
        match row:
            case {"status": ledger.NOT_MEASURED, "kind": ledger.DYNAMIC_KIND}:
                continue
            case {"status": ledger.NOT_MEASURED} if row.get("detail") != note:
                return False
    return result.measured_before_gaps


def _refusal(result: CheckResult) -> tuple[str, str, str] | None:
    """Identify a refused reader by its execution, outcome and reported cause."""
    if _usable(result):
        return None
    return result.execution, result.outcome, result.cause()


def _needs_base(result: CheckResult) -> bool:
    """Skip a base reader when neither count can improve on the candidate."""
    return bool(result.findings or not result.is_measured() or _sites(result))


def _totals(tree: AdapterContext) -> tuple[int, int]:
    """Sum production complexity and physical lines in one checkout."""
    with ReadRecord().complete():
        return shape.production_totals(tree)


def _readers(context: AdapterContext) -> tuple[list[str], list[str]]:
    """Select static readers and name the checks that require suite evidence."""
    selected: list[str] = []
    excluded: list[str] = []
    for name, check in context.config.checks.items():
        descriptor = AdapterDescriptor.adapter_for(check.adapter)
        if descriptor and descriptor.compares_static:
            continue
        if descriptor and descriptor.needs_suite:
            excluded.append(name)
        else:
            selected.append(name)
    return selected, excluded


def _regressions(
    current: dict[str, CheckResult], previous: dict[str, CheckResult],
) -> tuple[list[Finding], list[str]]:
    """Compare findings, gaps and refusal identities independently for each reader."""
    unavailable: list[str] = []
    findings: list[Finding] = []
    for name, result in previous.items():
        candidate = current[name]
        if refusal := _refusal(candidate):
            if _refusal(result) == refusal:
                unavailable.append(name)
            else:
                reason = f"{name} unmeasured: {result.cause()} -> {candidate.cause()}"
                findings.append(Finding(reason, 1, name, rule="change/findings"))
        measurements = (
            ("unmeasured sites", _sites(result), _sites(candidate)),
            ("findings", len(result.findings), len(candidate.findings)),
        )
        for label, old, new in measurements:
            if new > old:
                reason = f"{name} {label} {old} -> {new}"
                findings.append(Finding(reason, 1, name, rule="change/findings"))
    return findings, unavailable


def _compare(context: AdapterContext, historic: AdapterContext) -> CheckResult:
    """Judge static evidence and include both endpoint totals in every verdict."""
    selected, excluded = _readers(context)
    trees = [("base", historic), ("candidate", context)]
    if Workers.pool() > 1:
        with Workers.concurrent(iter(trees), _totals) as totals:
            before, after = totals
    else:
        before, after = _totals(historic), _totals(context)
    summary = f"production complexity {before[0]} -> {after[0]}, lines {before[1]} -> {after[1]}"
    summary += f", not compared: {excluded}"
    assert context.measure_static is not None
    current, previous = context.measure_static(context, historic, selected, _needs_base)
    assert context.base_override.base is not None
    findings: list[Finding] = []
    base_commit = context.base_override.base.commit
    transient = _temporary(context, base_commit)
    if transient:
        for path, line, value in dict.fromkeys(shape.added_literals(context, base_commit)):
            if value in transient:
                location = Location(path, line, line)
                findings.append(Finding(
                    f"Delete intermediate reference {value!r} at {location}", 1, str(location),
                    locations=(location,), rule="change/intermediate",
                ))
    regressions, unavailable = _regressions(current, previous)
    findings.extend(regressions)
    if unavailable:
        summary += f", unmeasured on both: {unavailable}"
    verdict = CheckRun(context.check, context.prefix).judge(findings, summary, {
        ResultField.PRODUCTION_COMPLEXITY: [before[0], after[0]],
        ResultField.LINES: [before[1], after[1]],
        ResultField.NOT_COMPARED: [*excluded, *unavailable],
        ResultField.UNMEASURED_ON_BOTH: unavailable,
    })
    verdict.resolved_base = context.base_override.base.commit
    return verdict


def _run(context: AdapterContext) -> CheckResult:
    """Check the working tree against a detached checkout of the pinned base."""
    choice = context.base_override
    if choice.base is None:
        return CheckRun(context.check, context.prefix).not_measured(str(choice.error))
    with Scratch.directory(prefix="qg-change-") as directory:
        target = Path(directory) / "base"
        checkout_base(context.root, choice.base.commit, target)
        with Scratch.fixed_input(target):
            historic = base_context(context, target)
            return _compare(context, historic)


ADAPTER = AdapterDescriptor(
    "change", (), _parse, _run,
    budget=lambda _spec: 2 * len(AdapterDescriptor.adapter_names()) * CHECK_BUDGET_SECONDS,
    compares_static=True, change_check=True,
    runs_suite=False, judges_tests=True, judges_non_code=True, measures="tree",
    profile_rule=ProfileRule(0, required=True, repository_wide=True, coverage_priority=99),
    layer=Layer.ELIMINATION,
    guidance=AdapterGuidance(
        principle="Keep every static check measurable and its finding count at or below the base.",
        fixes=("Delete unnecessary code, inline it or move it beside its caller, then merge related code.",),
        refused=("Trading one check against another.",),
    ),
    compares="static finding counts and added literals against the selected range",
    rules=CatalogRule.catalog(
        (), "findings", "intermediate", comparison_only=True,
        compares="candidate findings and production literals against their comparison trees",
    ),
)
