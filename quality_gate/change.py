"""Compare whole-tree measurements with the same gate on the judged base."""
from __future__ import annotations

import hashlib
import math
import re
from collections.abc import Iterator, Mapping, Sequence
from dataclasses import dataclass, field, replace
from functools import partial
from operator import itemgetter
from pathlib import Path

from . import ledger, shape
from .adapter_core import (
    ADAPTERS, AdapterContext, AdapterDescriptor, CatalogRule, ProfileRule, occurrence_spec,
)
from .fails_first import base_context, checkout_base, growth_refusal, replay_evidence
from .files import MeasurementUnavailableError, ReadRecord, Repository
from .gate_result import CheckOutcome, CheckResult, CheckRun, ComplexityTotals, ResultField
from .guidance import AdapterGuidance
from .json_input import mapping
from .policy import (
    Builtin, CHECK_BUDGET_SECONDS, CheckDef, Config, ConfigDocument, GateError, JsonValue, Layer,
)
from .runner import Scratch, Workers
from .thresholds import Finding, Location, format_number

_parse = partial(occurrence_spec, metric_version="change/1")


def _versions(repository: Repository, revision: str) -> set[str]:
    """Collect both file names and content identities at the base."""
    rows = repository.records(["ls-tree", "-rz", revision], "endpoint files")
    versions: set[str] = set()
    for row in rows:
        header, _, path = row.partition("\t")
        versions.update((path, header.split()[2]))
    return versions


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
    """Count each dynamic unmeasured site once, regardless of its path or line."""
    return sum(row.get("kind") == ledger.DYNAMIC_KIND for row in result.ledger)


def _unmeasured_subjects(result: CheckResult) -> int:
    note = (result.measurement or {}).get("working_tree", False)
    ignored = (ledger.DYNAMIC_KIND, "gap")
    return sum(
        row.get("count", len(row["paths"])) for row in result.ledger
        if row["status"] == ledger.NOT_MEASURED
        and row.get("kind") not in ignored
        and row.get("detail") != note
    )


def _usable(result: CheckResult) -> bool:
    """Recognize complete verdicts, including those withheld solely for gaps."""
    return (
        not _unmeasured_subjects(result)
        and not (result.measurement or {}).get("incomplete")
        and (result.is_measured() or result.measured_before_gaps)
    )


def _refusal(result: CheckResult) -> tuple[str, str, str, int] | None:
    """Require the same reader outcome, reason and extent of missing evidence."""
    if _usable(result):
        return None
    return result.execution, result.outcome, result.cause(), _unmeasured_subjects(result)


def _totals(tree: AdapterContext) -> tuple[int, int]:
    """Sum production decisions and physical lines in one checkout."""
    with ReadRecord().complete():
        return shape.production_totals(tree)


def _readers(context: AdapterContext) -> tuple[list[str], list[str]]:
    """Select static readers, static subsets and suite checks left uncompared."""
    selected: list[str] = [Builtin.INVENTORY, Builtin.HYGIENE]
    excluded: list[str] = []
    for name, check in context.config.checks.items():
        descriptor = AdapterDescriptor.adapter_for(check.adapter)
        if descriptor is None or descriptor.compares_static:
            continue
        if not descriptor.needs_suite:
            selected.append(name)
        elif descriptor.static_subset is not None:
            selected.append(name)
            excluded.append(f"{name} (suite rules)")
        else:
            excluded.append(name)
    return selected, excluded


def _catalog_for(context: AdapterContext, name: str) -> dict[str, CatalogRule]:
    """Map full catalog rule ids to their declared CatalogRule for check NAME."""
    if name in context.builtin_rules:
        prefix, rules = name, context.builtin_rules[name]
    else:
        check = context.config.checks[name]
        descriptor = AdapterDescriptor.adapter_for(check.adapter)
        if descriptor is None:
            raise GateError(f"{name}: unknown adapter {check.adapter!r}")
        prefix, rules = descriptor.name, descriptor.rules
    return {f"{prefix}/{rule.id}": rule for rule in rules}


def _finite_number(value: JsonValue, label: str) -> int | float:
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value):
        raise GateError(f"{label}: expected a finite number, got {value!r}")
    return value


def _rule_key(name: str, document: Mapping[str, JsonValue], spec: CatalogRule, raw_rule: str) -> str:
    if not spec.diagnostic_code:
        return raw_rule
    detail = mapping(document.get("measurement"), f"{name}: {raw_rule} diagnostic detail")
    code = detail.get("rule")
    if not isinstance(code, str) or not code.strip():
        raise GateError(f"{name}: finding {raw_rule!r} lacks measurement.rule diagnostic code")
    return f"{raw_rule}:{code}"


type _Improvement = tuple[float, str, str, str]
_CANDIDATE_CONFIG = "candidate"
_BASE_CONFIG = "base"
_CONFIG_SUFFIXES = {_CANDIDATE_CONFIG: ("", ""), _BASE_CONFIG: (" (base config)", ":base")}


def _check_policy_changed(
    context: AdapterContext, historic: AdapterContext, base_config: Config,
    base_check: CheckDef, current: CheckDef,
) -> bool:
    base = (base_check.spec, base_config.python_import_roots, base_config.error_root)
    candidate = (current.spec, context.config.python_import_roots, context.config.error_root)
    if base != candidate:
        return True
    descriptor = AdapterDescriptor.adapter_for(base_check.adapter)
    assert descriptor is not None
    base_inputs = tuple(descriptor.configuration_inputs(base_check))
    cand_inputs = tuple(descriptor.configuration_inputs(current))
    base_raws = list(map(Repository(historic.root).read_input, base_inputs))
    cand_raws = list(map(Repository(context.root).read_input, cand_inputs))
    return (base_inputs, base_raws) != (cand_inputs, cand_raws)


def _rule_totals(
    name: str, result: CheckResult, catalog: Mapping[str, CatalogRule],
) -> dict[str, tuple[str, int | float]]:
    """Sum max(0, value - threshold) per rule in its declared unit."""
    totals: dict[str, tuple[str, int | float]] = {}
    for document in result.finding_documents():
        raw_rule = str(document.get("rule", ""))
        spec = catalog.get(raw_rule)
        if spec is None:
            raise GateError(f"{name}: finding names unknown catalog rule {raw_rule!r}")
        key = _rule_key(name, document, spec, raw_rule)
        excess = (
            _finite_number(document.get(ResultField.VALUE), f"{name}: {key} value")
            - _finite_number(document.get(ResultField.THRESHOLD), f"{name}: {key} threshold")
        )
        if excess > 0:
            totals[key] = (spec.unit, totals.get(key, ("", 0))[1] + excess)
    return totals


@dataclass
class _Comparison:
    """Accumulate comparison findings, unmeasured readers, rule rows and improvements."""
    findings: dict[str, Finding] = field(default_factory=dict)
    unavailable: list[str] = field(default_factory=list)
    base_unavailable: list[str] = field(default_factory=list)
    rows: list[dict[str, JsonValue]] = field(default_factory=list)
    improvements: list[_Improvement] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)

    def compare(
        self, context: AdapterContext, names: Sequence[str],
        current: Mapping[str, CheckResult], previous: Mapping[str, CheckResult],
        *, config: str = _CANDIDATE_CONFIG,
    ) -> None:
        """Compare refusals, gaps and per-rule amounts for every named reader."""
        label_s, loc_s = _CONFIG_SUFFIXES[config]
        available = current.keys() & previous.keys()
        for name in names:
            label, loc = f"{name}{label_s}", f"{name}{loc_s}"
            if name not in available:
                self.findings[loc] = Finding(
                    f"{label} unmeasured: missing comparison result", 1, loc, rule="change/findings",
                )
                continue
            result, candidate = previous[name], current[name]
            if not self.comparable(label, loc, result, candidate):
                continue
            self.compare_rules(name, label, (config, loc_s), (result, candidate), _catalog_for(context, name))
            if (new_sites := _sites(candidate)) > (old_sites := _sites(result)):
                self.findings[loc] = Finding(
                    f"{label} unmeasured sites {old_sites} -> {new_sites}", 1, loc, rule="change/findings",
                )

    def comparable(self, label: str, loc: str, result: CheckResult, candidate: CheckResult) -> bool:
        """Record unavailable endpoints and reject changes in refusal evidence."""
        if (reason := _refusal(candidate)) is not None:
            if reason == _refusal(result):
                self.unavailable.append(label)
            else:
                self.findings[loc] = Finding(
                    f"{label} unmeasured: {result.cause()} -> {candidate.cause()}", 1, loc,
                    rule="change/findings",
                )
            return False
        if not _usable(result):
            self.base_unavailable.append(f"{label} (base unmeasured)")
            return False
        return True

    def compare_rules(
        self, name: str, label: str, policy: tuple[str, str], endpoints: tuple[CheckResult, CheckResult],
        catalog: Mapping[str, CatalogRule],
    ) -> None:
        """Align both measurements by catalog identity, filling absent amounts with zero."""
        config, loc_s = policy
        if endpoints[1].adapter == shape.ADAPTER.name:
            _compare_complexity(*endpoints, self, config)
        before, after = (_rule_totals(name, endpoint, catalog) for endpoint in endpoints)
        for key in sorted(before.keys() | after.keys()):
            unit = before.get(key, after.get(key, ("", 0)))[0]
            old_val, new_val = before.get(key, ("", 0))[1], after.get(key, ("", 0))[1]
            entry = f"{label}: {key} {format_number(old_val)} -> {format_number(new_val)} {unit}"
            if new_val > old_val:
                key_loc = f"{name}:{key}{loc_s}"
                self.findings[key_loc] = Finding(entry, 1, key_loc, rule="change/findings")
            elif new_val < old_val:
                self.improvements.append((float(new_val - old_val), name, key, entry))
            self.rows.append({
                "check": name, "rule": key, "unit": unit, "before": old_val, "after": new_val,
                "config": config,
            })


def _affected_checks(
    context: AdapterContext, historic: AdapterContext, base_config: Config,
    selected: Sequence[str], acc: _Comparison,
) -> list[str]:
    """Report removed readers and select surviving checks with different inputs."""
    affected: list[str] = []
    for name in sorted(base_config.checks.keys() & set(selected)):
        base_check = base_config.checks[name]
        current = context.config.checks.get(name)
        if current is None or current.adapter != base_check.adapter:
            msg = f"{name} unmeasured: removed from policy or adapter changed from {base_check.adapter}"
        else:
            if _check_policy_changed(context, historic, base_config, base_check, current):
                affected.append(name)
            continue
        acc.findings[name] = Finding(msg, 1, name, rule="change/findings")
    return affected


def _result_complexity(result: CheckResult) -> ComplexityTotals:
    if result.complexity is not None:
        return result.complexity
    if result.outcome == CheckOutcome.NOT_APPLICABLE:
        return ComplexityTotals(0, 0)
    raise GateError(f"{result.id}: missing complexity facts")


def _compare_complexity(
    previous: CheckResult, current: CheckResult, acc: _Comparison, config: str,
) -> None:
    """Compare total decisions D and excess E without a call graph."""
    name = current.id
    label_s, loc_s = _CONFIG_SUFFIXES[config]
    rule_id = f"{shape.ADAPTER.name}/{shape.COMPLEXITY_RULE}"
    try:
        delta = shape.compare_complexity(
            _result_complexity(previous),
            _result_complexity(current),
        )
    except (GateError, MeasurementUnavailableError, OSError, ValueError) as error:
        loc = f"{name}:complexity{loc_s}"
        acc.findings[loc] = Finding(
            f"{name}{label_s}/complexity unmeasured: {error}", 1, loc, rule="change/findings",
        )
        return

    acc.rows.append({
        "check": name, "rule": rule_id, "unit": CatalogRule.EXCESS,
        "before": delta.before.excess, "after": delta.after.excess,
        "decisions_before": delta.before.decisions, "decisions_after": delta.after.decisions,
        "moved_by_splitting": delta.moved, "config": config,
    })
    moved_note = ""
    if delta.moved:
        moved_note = f", {delta.moved} moved by splitting"
        acc.notes.append(f"{name}{label_s}: {delta.moved} excess moved by splitting")
    entry = (
        f"{name}{label_s}: {rule_id} "
        f"{delta.before.excess} -> {delta.after.excess} excess "
        f"(decisions {delta.before.decisions} -> {delta.after.decisions}{moved_note})"
    )
    if delta.worse:
        loc = f"{name}:{rule_id}{loc_s}"
        acc.findings[loc] = Finding(entry, 1, loc, rule="change/findings")
    elif delta.credited > 0:
        acc.improvements.append((-float(delta.credited), name, rule_id, entry))


def _base_policy_regressions(context: AdapterContext, historic: AdapterContext, acc: _Comparison) -> None:
    """Also compare removed, replaced or policy-changed checks under the valid base policy."""
    raw = Repository(historic.root).read_input(context.config.path.name)
    if raw is None:
        return
    try:
        base_config = ConfigDocument(historic.root / context.config.path.name, raw).config(ADAPTERS)
    except GateError as error:
        acc.findings["policy:base"] = Finding(
            f"base policy unmeasured: {error}", 1, "policy:base", rule="change/findings",
        )
        return
    base_ctx = replace(context, config=base_config, settings_root=historic.root, prior={})
    selected, _ = _readers(base_ctx)
    affected = _affected_checks(context, historic, base_config, selected, acc)
    if affected:
        assert context.measure_static is not None
        current_map, previous_map = context.measure_static(
            base_ctx, replace(historic, config=base_config, settings_root=historic.root), affected,
        )
        acc.compare(base_ctx, affected, current_map, previous_map, config=_BASE_CONFIG)


def _intermediate_findings(context: AdapterContext, base_commit: str) -> list[Finding]:
    """Match added references only against content absent from both endpoints."""
    transient = _temporary(context, base_commit)
    hits = dict.fromkeys(shape.added_literals(context, base_commit)) if transient else ()
    findings: list[Finding] = []
    for path, line, value in hits:
        if value in transient:
            loc = Location(path, line, line)
            findings.append(Finding(
                f"Delete intermediate reference {value!r} at {loc}", 1, str(loc),
                locations=(loc,), rule="change/intermediate",
            ))
    return findings


def _compare(context: AdapterContext, historic: AdapterContext) -> CheckResult:
    """Judge static evidence per rule and include both endpoint totals in every verdict."""
    selected, excluded = _readers(context)
    trees = [("base", historic), ("candidate", context)]
    with Workers.concurrent(iter(trees), _totals) as totals:
        before, after = totals
    assert context.measure_static is not None
    current, previous = context.measure_static(context, historic, selected)
    assert context.base_override.base is not None
    base_commit = context.base_override.base.commit
    findings = _intermediate_findings(context, base_commit)
    acc = _Comparison()
    acc.compare(context, selected, current, previous)
    _base_policy_regressions(context, historic, acc)
    red, reason = replay_evidence(context)
    if refusal := growth_refusal(before[0], after[0], red=red):
        refusal = f"{refusal}: {reason}"
        acc.findings["growth"] = Finding(refusal, 1, "production decisions", rule="change/findings")
    findings.extend(acc.findings.values())
    not_compared = [*excluded, *acc.unavailable, *acc.base_unavailable]
    summary = (
        f"{len(acc.improvements)} rules better, {len(acc.findings)} worse; "
        f"production decisions {before[0]} -> {after[0]}, lines {before[1]} -> {after[1]}; "
        f"not compared: {not_compared}"
    )

    if acc.unavailable:
        summary += f"; unmeasured on both: {acc.unavailable}"
    summary = "; ".join([summary, *acc.notes])
    verdict = CheckRun(context.check, context.prefix).judge(findings, summary, {
        ResultField.PRODUCTION_COMPLEXITY: [before[0], after[0]], ResultField.LINES: [before[1], after[1]],
        ResultField.NOT_COMPARED: not_compared, ResultField.UNMEASURED_ON_BOTH: acc.unavailable,
        ResultField.RULES: acc.rows,
    })
    verdict.best_lines = (
        (f"{context.prefix}: best: {'; '.join(map(itemgetter(3), sorted(acc.improvements)[:5]))}",)
        if acc.improvements else ()
    )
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
            historic = replace(base_context(context, target), settings_root=context.root)
            return _compare(context, historic)


ADAPTER = AdapterDescriptor(
    "change", (), _parse, _run,
    budget=lambda _spec: 2 * len(AdapterDescriptor.adapter_names()) * CHECK_BUDGET_SECONDS,
    compares_static=True, change_check=True,
    runs_suite=False, judges_tests=True, judges_non_code=True, measures="tree",
    profile_rule=ProfileRule(0, required=True, repository_wide=True, coverage_priority=99),
    layer=Layer.ELIMINATION,
    guidance=AdapterGuidance(
        principle=(
            "Keep every static check measurable and every rule amount at or below the base."
        ),
        fixes=("Delete unnecessary code, inline it or move it beside its caller, then merge related code.",),
        refused=("Trading one check against another.",),
    ),
    compares="per-rule amounts, gaps and added literals against the selected range",
    rules=CatalogRule.catalog(
        (), "findings", "intermediate", comparison_only=True,
        compares="per-rule amounts and production literals against their comparison trees",
        unit=CatalogRule.OCCURRENCES,
    ),
)
