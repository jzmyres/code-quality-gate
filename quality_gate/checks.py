"""Shared check machinery, the check runner and the combined check command.

DECISION_MESSAGES supplies the accepted decisions for both reporting
and exit-status selection.
"""
from __future__ import annotations

import contextlib
import datetime
import json
import os
import signal
import sys
import tempfile
import time
import uuid
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass, field, replace
from pathlib import Path
from types import FrameType

from . import gate_result as gate_result
from .adapters import (
    AdapterDescriptor,
    DependencyEvidence,
    GraphCache,
    adapter_for,
    bounded_graph_report,
    extract_contract_graph,
    measure_change_cost,
    measure_history,
    module_contract_findings,
    module_ownership,
    empty_class_selection,
)
from .files import (
    BUILTIN_RESULT_KINDS,
    CheckScope,
    CheckSelection,
    DiffBase,
    DiffBaseOverride,
    GitInspectionError,
    InventoryClasses,
    _class_text,
    _git,
    _split_nul,
    _untracked_files,
    changed_paths,
    hygiene_result as hygiene_result,
    read_regular,
    requested_scope as requested_scope,
    resolve_diff_base,
    resolve_scope as resolve_scope,
    source_languages,
    validate_inventory,
)
from .json_input import mapping
from .gate_result import (
    NOT_APPLICABLE,
    AdapterContext,
    CheckResult as CheckResult,
    _budget_detail,
    _check_result,
    _tail_diagnostics,
)
from .policy import (
    LAYER_ORDER,
    MODULE_CONTRACTS_ID,
    RATCHET_BUDGET_SECONDS,
    AdapterName,
    CheckDef,
    Config,
    ConfigError,
    GateError as GateError,
    UsageError,
    _policy_order,
    _required,
)
from .ratchet import (
    RUN_DATE,
    BaselineEntry,
    pruned_entries,
    recorded_entries,
    write_baseline as write_baseline,
)
from .trust import (
    RevisionPolicyError,
    Trust,
    first_parent,
    layer_diff_base,
    read_revision_config,
    revision_has_policy,
    revision_staging_area,
    revision_tree,
)
from .runner import (
    CheckDeadline,
    RunTimeoutError,
    check_deadline,
    execution_outcome,
    mark_step,
    remaining_budget,
)

RUN_ALLOWANCE_SECONDS = 300


class RunCleanupError(UsageError):
    """The run directory could not be removed after the checks ran."""


def _require_distinct(command: str, identifiers: list[str]) -> None:
    seen: set[str] = set()
    for identifier in identifiers:
        if identifier in seen:
            raise UsageError(f"qg.py {command}: duplicate check id {identifier!r}")
        seen.add(identifier)


def _needed_order(config: Config, selected: list[CheckDef]) -> list[str]:
    needed = {check.id for check in selected}
    for check in reversed(list(config.checks.values())):
        if check.id in needed:
            needed.update(_required(config, check))
    return _policy_order(config, needed)


def _check_descriptor(check: CheckDef) -> AdapterDescriptor:
    descriptor = adapter_for(check.adapter)
    if descriptor is None or descriptor.run is None:
        raise GateError(f"unsupported adapter {check.adapter!r}")
    return descriptor


def _empty_class_result(context: AdapterContext, budget: int) -> CheckResult | None:
    check = context.check
    empty = empty_class_selection(context)
    if empty is None:
        return None
    names, detail = empty
    reason = f"0 files (no files selected, classes: {_class_text(names)})"
    if detail:
        reason = f"{reason}. {detail}"
        if check.adapter in gate_result.CRAP_ADAPTERS:
            reason = f"{reason}; zero inputs is not a pass"
    outcome = gate_result.FAIL if detail else NOT_APPLICABLE
    print(f"{context.prefix}: {outcome}: {reason}", file=sys.stderr)
    return _check_result(check, None, outcome, budget_seconds=budget, reason=reason, measurement={"files": 0})


def _adapter_runner(
    root: Path,
    config: Config,
    check: CheckDef,
    files: list[str],
    classes: dict[str, str],
    prefix: str,
    evidence_dir: Path,
    prior: dict[str, CheckResult],
    base_override: DiffBaseOverride | None = None,
    selection: CheckSelection | None = None,
    graph_cache: GraphCache | None = None,
) -> CheckResult:
    descriptor = _check_descriptor(check)
    effective = check if check.descriptor is descriptor else replace(check, descriptor=descriptor)
    context = AdapterContext(
        root, config, effective, files,
        classes, prefix, prior, evidence_dir, base_override, selection, inventory_files=files,
        graph_cache=graph_cache,
    )
    assert descriptor.run is not None
    result = _empty_class_result(context, descriptor.budget(check.spec))
    if result is None:
        result = descriptor.run(context)
    result.enforcement = check.enforcement
    result.declared_location_coverage = descriptor.location_coverage
    return result


def run_check(
    root: Path,
    config: Config,
    check: CheckDef,
    files: list[str],
    classes: dict[str, str],
    *,
    prefix: str,
    evidence_dir: Path,
    prior: dict[str, CheckResult] | None = None,
    base_override: DiffBaseOverride | None = None,
    selection: CheckSelection | None = None,
    graph_cache: GraphCache | None = None,
) -> CheckResult:
    _check_descriptor(check)
    start = time.monotonic()
    with check_deadline(check.id, start, _check_budget(check)):
        result = _adapter_runner(
            root, config, check, files, classes, prefix, evidence_dir,
            prior or {}, base_override, selection, graph_cache,
        )
    result.duration_seconds = time.monotonic() - start
    return result


def _check_budget(check: CheckDef) -> int:
    return _check_descriptor(check).budget(check.spec)


def _skipped(check: CheckDef) -> CheckResult:
    budget = _check_budget(check)
    return _check_result(
        check, None, "unsupported", execution="error", budget_seconds=budget,
        reason="skipped because inventory failed",
    )


def _builtin_result(
    identifier: str,
    *,
    ok: bool,
    duration_seconds: float,
    messages: list[str],
    execution: str,
    argv: list[str] | None,
) -> CheckResult:
    diagnostics = _tail_diagnostics(
        messages, argv=argv, exit_code=0 if ok else 1
    )
    return CheckResult(
        id=identifier,
        kind=identifier,
        tier=None,
        enforcement="enforced",
        adapter=identifier,
        evidence=(),
        metric_version=f"{identifier}/1",
        outcome="pass" if ok else "fail",
        execution=execution,
        duration_seconds=duration_seconds,
        budget_seconds=None,
        satisfied=ok,
        reason=None if ok else diagnostics.output_tail,
        diagnostics=diagnostics,
    )


def _run_inventory(
    root: Path, config: Config
) -> tuple[int, list[str], dict[str, str], list[str], str, float, list[str] | None]:
    start = time.monotonic()
    try:
        files, classes, violations = validate_inventory(root, config)
    except GateError as error:
        message = f"inventory: {error}"
        print(message, file=sys.stderr)
        argv = error.argv if isinstance(error, GitInspectionError) else None
        return 1, [], {}, [message], "error", time.monotonic() - start, argv
    if violations:
        messages = [f"inventory: {violation}" for violation in violations]
        for message in messages:
            print(message, file=sys.stderr)
        return 1, files, classes, messages, "completed", time.monotonic() - start, None
    print(f"inventory: {len(files)} files match {len(config.rules)} rules")
    return 0, files, classes, [], "completed", time.monotonic() - start, None


def _prune_option_error(
    config: Config, requested: list[str], message: str
) -> tuple[int, gate_result.RunDocument]:
    print(message, file=sys.stderr)
    return 2, gate_result.error_document(
        config.path,
        message,
        loaded_digest=config.policy_sha256,
        prune={
            "requested": requested,
            "performed": False,
            "reason": message,
        },
    )


def _run_limit(selected_checks: Iterable[CheckDef], *, contract_extraction: bool = False) -> float:
    """In-process analysis takes time even over bounded inputs, so the run
    allowance lets a subprocess exhaust its own budget and end the check.
    The run timer starts before any subprocess, so a limit of exactly the
    check budgets would always fire first for a hanging last check.
    """
    return (
        sum(_check_budget(check) for check in selected_checks)
        + RATCHET_BUDGET_SECONDS * contract_extraction
        + RUN_ALLOWANCE_SECONDS
    )


_SignalHandler = Callable[[int, FrameType | None], object] | int | None


def _arm_run_limit(limit: float) -> _SignalHandler:
    def handler(_signum: int, _frame: FrameType | None) -> None:
        raise RunTimeoutError(limit, RUN_ALLOWANCE_SECONDS)

    previous = signal.signal(signal.SIGALRM, handler)
    signal.setitimer(signal.ITIMER_REAL, limit)
    return previous


def _disarm_run_limit(previous: _SignalHandler) -> None:
    signal.setitimer(signal.ITIMER_REAL, 0.0)
    signal.signal(signal.SIGALRM, previous)


def _run_cleanup_message(directory: tempfile.TemporaryDirectory[str], error: OSError) -> str:
    return f"check: cannot remove the run directory {directory.name}: {error}"


def _remove_run_directory(directory: tempfile.TemporaryDirectory[str], *, report: bool = False) -> None:
    try:
        directory.cleanup()
    except OSError as error:
        message = _run_cleanup_message(directory, error)
        if report:
            print(message, file=sys.stderr)
        else:
            raise RunCleanupError(message) from error


def _contract_message(finding: dict[str, object]) -> str:
    if finding["rule"] == "module-interface":
        edge = finding["edge"]
        conditions = finding["failed_conditions"]
        assert isinstance(edge, dict) and isinstance(conditions, list)
        assert all(isinstance(condition, str) for condition in conditions)
        failed = ", ".join(conditions)
        permitted = json.dumps(finding["permitted_entry_points"], ensure_ascii=False)
        return (
            f"module-interface: {edge['source']}:{edge['line']} -> {edge['target']} ({edge['kind']}), "
            f"{finding['source_module']} -> {finding['target_module']}: {failed}; "
            f"permitted entry points: {permitted}"
        )
    location = f"{finding['file']}:{finding['line']}: " if "line" in finding else ""
    return f"{finding['rule']}: {location}{finding['message']}"


def _require_contract_budget() -> None:
    if remaining_budget(RATCHET_BUDGET_SECONDS) <= 0:
        raise TimeoutError("module contract budget exceeded")


def _contract_extraction_error(
    error: Exception, deadline: CheckDeadline, partial: DependencyEvidence, findings: list[dict[str, object]],
) -> tuple[dict[str, object] | None, str]:
    message = str(error)
    execution = "error"
    if remaining_budget(deadline.seconds) <= 0:
        message = _budget_detail(f"{deadline.step}: {message}", deadline.started, deadline.seconds)
        execution = "budget"
    findings.append({"rule": "module-extraction", "stage": deadline.step, "message": message})
    return (partial.report() if partial.reader_refusals else None), execution


def _extract_module_contracts(
    root: Path, config: Config, owners: dict[str, str], classes: InventoryClasses, evidence_dir: Path,
    findings: list[dict[str, object]], *, inventory_files: list[str], graph_cache: GraphCache | None,
) -> tuple[dict[str, object] | None, str]:
    start = time.monotonic()
    budget = RATCHET_BUDGET_SECONDS
    partial = DependencyEvidence(python_import_roots=config.python_import_roots)
    with check_deadline("module-contracts", start, budget) as deadline:
        try:
            mark_step("module graph inputs")
            _require_contract_budget()
            graph = extract_contract_graph(
                root, config, owners, classes, evidence_dir, partial,
                inventory_files=inventory_files, graph_cache=graph_cache,
            )
            _require_contract_budget()
            mark_step("module interface evaluation")
            findings.extend(module_contract_findings(config, owners, graph, classes.tracked_code_paths))
            _require_contract_budget()
        except RunTimeoutError:
            raise
        except (GateError, ValueError, TimeoutError, RecursionError) as error:
            return _contract_extraction_error(error, deadline, partial, findings)
        finally:
            findings[:0] = [{"rule": "module-extraction", **row} for row in partial.reader_refusals]
    return graph.report(), "completed"


def _tree_entry_modes(root: Path, commit: str, paths: Iterable[str]) -> dict[str, str]:
    raw = _git(
        root, ["--literal-pathspecs", "ls-tree", "-t", "-z", "--full-tree", commit, "--", *paths],
        "base tree inspection",
    )
    entries = {}
    for record in _split_nul(raw):
        metadata, _, path = record.partition("\t")
        entries[path] = metadata.split()[0]
    return entries


def _validate_protected_tree(root: Path, config: Config, base: DiffBase) -> None:
    declarations = {
        path: f"modules.{name}.protected_paths[{index}]"
        for name, module in config.modules.items()
        for index, path in enumerate(module.protected_paths)
    }
    if not declarations:
        return
    modes = _tree_entry_modes(root, base.commit, declarations)
    entry_kinds = {None: "no entry for", "040000": "directory", "120000": "symlink", "160000": "gitlink"}
    for path, item in declarations.items():
        mode = modes.get(path)
        if mode not in ("100644", "100755"):
            kind = entry_kinds[mode]
            raise ConfigError(
                f"{config.path}: {item}: expected a regular file in diff base {base.commit}, "
                f"got {kind} {path!r}"
            )


def _shared_changed_paths(
    root: Path, config: Config, diff: DiffBaseOverride,
) -> tuple[set[str] | frozenset[str], str | None]:
    if config.shared_base is None:
        return frozenset(), None
    try:
        base = diff.for_scope(root, config.shared_base)
        _validate_protected_tree(root, config, base)
        paths = changed_paths(root, base.commit, "changed-file selection")
        paths.update(_untracked_files(root))
        return paths, base.commit
    except UsageError:
        raise
    except GateError as error:
        raise UsageError(f"module-contracts: {error}") from error


def _shared_entry_point_findings(
    config: Config, owners: dict[str, str], changed: set[str] | frozenset[str],
) -> list[dict[str, object]]:
    protected = {path for module in config.modules.values() for path in module.protected_paths}
    edited_protected = sorted(protected.intersection(changed))
    features = sorted((changed - protected).intersection(owners))
    return [
        {"rule": "shared-entry-point", "file": feature, "module": owners[feature],
         "protected_path": path,
         "message": f"{feature} changes with protected path {path}. Put the registration or "
                    f"documentation beside {feature} in module {owners[feature]}."}
        for feature in features for path in edited_protected
    ]


def _inventory_blocked_contracts(
    config: Config, files: list[str], classes: dict[str, str], changed: set[str] | frozenset[str],
) -> tuple[str, dict[str, str] | None]:
    skipped = "skipped" if config.shared_base is None else "graph checks skipped"
    message = f"module-contracts: {skipped} because inventory failed"
    owners = None
    if changed and isinstance(classes, InventoryClasses):
        owners, _ = module_ownership(config, files, classes)
    return message, owners


def _record_contract_ownership(
    config: Config, owners: dict[str, str] | None, changed: set[str] | frozenset[str],
    measurement: dict[str, object] | None, findings: list[dict[str, object]],
) -> dict[str, object] | None:
    if owners is None:
        return measurement
    findings.extend(_shared_entry_point_findings(config, owners, changed))
    return {**(measurement or {}), "owners": owners}


def _run_module_contracts(
    root: Path, config: Config, files: list[str], classes: dict[str, str],
    inventory_code: int, evidence_dir: Path, diff: DiffBaseOverride, graph_cache: GraphCache | None = None,
) -> CheckResult:
    print("check: module-contracts", flush=True)
    start = time.monotonic()
    findings: list[dict[str, object]] = []
    execution = "completed"
    measurement = None
    budget = None
    messages = []
    changed, resolved_base = _shared_changed_paths(root, config, diff)
    if inventory_code != 0:
        execution = "error"
        message, owners = _inventory_blocked_contracts(config, files, classes, changed)
        messages.append(message)
    else:
        assert isinstance(classes, InventoryClasses)
        owners, findings = module_ownership(config, files, classes)
        if not findings and len(config.modules) >= 2:
            budget = RATCHET_BUDGET_SECONDS
            measurement, execution = _extract_module_contracts(
                root, config, owners, classes, evidence_dir, findings, inventory_files=files,
                graph_cache=graph_cache,
            )
    measurement = _record_contract_ownership(config, owners, changed, measurement, findings)
    messages.extend(f"module-contracts: {_contract_message(row)}" for row in findings)
    for message in messages:
        print(message, file=sys.stderr)
    result = _builtin_result(
        "module-contracts", ok=not messages, duration_seconds=time.monotonic() - start,
        messages=messages, execution=execution, argv=None,
    )
    result.findings = findings
    result.budget_seconds = budget
    result.resolved_base = resolved_base
    result.measurement = measurement
    return result


@dataclass
class LedgerRun:
    destination: Path
    supplied: str
    run_id: str | None = None
    selected: list[str] | None = None
    scope: CheckScope = field(default_factory=requested_scope)
    start: gate_result.ConsumerIdentity = field(default_factory=gate_result.unknown_identity)
    interrupted: dict[str, object] | None = None

    @contextlib.contextmanager
    def dispatch(self, identifier: str, check: CheckDef | None) -> Iterator[None]:
        started = time.monotonic()
        try:
            yield
        except BaseException as error:
            self.interrupted = {
                "id": identifier,
                "adapter": check.adapter if check else identifier,
                "metric_version": check.metric_version if check else f"{identifier}/1",
                "execution": "interrupted",
                "outcome": None,
                "satisfied": None,
                "duration_seconds": round(time.monotonic() - started, 6),
                "termination": type(error).__name__,
            }
            raise


def _begin_ledger(
    ledger: LedgerRun, root: Path, selected: list[str] | None, scope: CheckScope,
) -> None:
    ledger.selected = selected
    ledger.scope = scope
    ledger.run_id = str(uuid.uuid4())
    ledger.start = gate_result.consumer_identity(root, strict=True)


def _dispatch_attempt(
    ledger: LedgerRun | None, identifier: str, check: CheckDef | None = None,
) -> contextlib.AbstractContextManager[None]:
    return ledger.dispatch(identifier, check) if ledger is not None else contextlib.nullcontext()


def _dispatch_module_contracts(
    root: Path, config: Config, files: list[str], classes: dict[str, str], inventory_code: int,
    directory: Path, diff: DiffBaseOverride, ledger: LedgerRun | None, results: list[CheckResult],
    graph_cache: GraphCache,
) -> None:
    with _dispatch_attempt(ledger, "module-contracts"):
        evidence_dir = directory / "module-contracts"
        evidence_dir.mkdir()
        result = _run_module_contracts(
            root, config, files, classes, inventory_code, evidence_dir, diff, graph_cache,
        )
        results.append(result)


def _run_selected_check(
    root: Path, config: Config, check: CheckDef, files: list[str], classes: dict[str, str],
    directory: Path, prior: dict[str, CheckResult], diff: DiffBaseOverride,
    inventory_code: int, graph_cache: GraphCache,
) -> CheckResult:
    if inventory_code != 0:
        result = _skipped(check)
        print(f"check: {check.id}: {result.reason}", file=sys.stderr)
        if check.adapter == "module_tree":
            result.report_fields["selection"] = CheckSelection({}, {}, "inventory failed").report()
        return result
    evidence_dir = directory / check.id
    evidence_dir.mkdir()
    prefix = f"check: {check.id}"
    print(f"{prefix} ({check.adapter})", flush=True)
    return run_check(
        root, config, check, files, classes, prefix=prefix, evidence_dir=evidence_dir,
        prior=prior, base_override=diff, graph_cache=graph_cache,
    )


def _read_only_graph_check(adapter: str) -> bool:
    return adapter in {AdapterName.MODULE_GRAPH, AdapterName.MODULE_TREE}


def _snapshot_graph_languages(root: Path, config: Config, classes: dict[str, str], cache: GraphCache) -> None:
    """Resolve deferred inventory languages before a check can change the checkout."""
    if not isinstance(classes, InventoryClasses):
        return
    for path in sorted(classes.deferred_links):
        try:
            source_languages(root, [path], config, classes)
        except GateError as error:
            cache.classification_errors[path] = error


def _policy_graph_cache(
    root: Path, config: Config, classes: dict[str, str], inventory_code: int,
    checks: list[CheckDef], module_contracts: bool,
) -> GraphCache:
    cache = GraphCache()
    if inventory_code != 0:
        return cache
    if module_contracts or any(_read_only_graph_check(check.adapter) for check in checks):
        _snapshot_graph_languages(root, config, classes, cache)
    return cache


def _dispatch_configured_checks(
    root: Path, config: Config, files: list[str], classes: dict[str, str], inventory_code: int,
    checks: list[CheckDef], diff: DiffBaseOverride, directory: Path, graph_cache: GraphCache,
    results: list[CheckResult], ledger: LedgerRun | None,
) -> None:
    prior: dict[str, CheckResult] = {}
    for check in checks:
        with _dispatch_attempt(ledger, check.id, check):
            outcome = _run_selected_check(
                root, config, check, files, classes, directory, prior, diff,
                inventory_code, graph_cache,
            )
            results.append(outcome)
        if not _read_only_graph_check(check.adapter):
            graph_cache.clear()
        prior[check.id] = outcome


def _policy_results(
    root: Path, config: Config, files: list[str], classes: dict[str, str], inventory_code: int,
    selected_checks: list[CheckDef], base_override: DiffBaseOverride | None,
    directory: Path, module_contracts: bool,
    *, results: list[CheckResult] | None = None, ledger: LedgerRun | None = None,
) -> list[CheckResult]:
    if results is None:
        results = []
    if base_override is None:
        base_override = resolve_diff_base(root)
    graph_cache = _policy_graph_cache(
        root, config, classes, inventory_code, selected_checks, module_contracts,
    )
    if module_contracts:
        _dispatch_module_contracts(
            root, config, files, classes, inventory_code, directory, base_override, ledger,
            results, graph_cache,
        )
    _dispatch_configured_checks(
        root, config, files, classes, inventory_code, selected_checks, base_override, directory,
        graph_cache, results, ledger,
    )
    return results


def _run_policy_checks(
    root: Path,
    config: Config,
    files: list[str],
    classes: dict[str, str],
    inventory_code: int,
    selected_ids: list[str] | None = None,
    *,
    base_override: DiffBaseOverride | None = None,
    module_contracts: bool = False,
    results: list[CheckResult] | None = None,
    ledger: LedgerRun | None = None,
) -> list[CheckResult]:
    selected = list(config.checks) if selected_ids is None else selected_ids
    selected_checks = [config.checks[identifier] for identifier in selected]
    run_directory = tempfile.TemporaryDirectory(prefix="qg-run-")
    contract_extraction = module_contracts and inventory_code == 0 and len(config.modules) >= 2
    previous = _arm_run_limit(_run_limit(selected_checks, contract_extraction=contract_extraction))
    try:
        try:
            results = _policy_results(
                root, config, files, classes, inventory_code, selected_checks,
                base_override, Path(run_directory.name), module_contracts, results=results, ledger=ledger,
            )
        except BaseException:
            _remove_run_directory(run_directory, report=True)
            raise
        else:
            _remove_run_directory(run_directory)
    finally:
        _disarm_run_limit(previous)
    return results


def _write_pruned(
    check: CheckDef,
    destination: Path,
    entries: list[BaselineEntry],
    writes: list[bool],
) -> tuple[bool, str | None]:
    before = None
    with contextlib.suppress(GateError):
        before = read_regular(destination.parent, destination.name)
    try:
        written = write_baseline(
            destination,
            entries,
            check_id=check.id,
            metric_version=check.metric_version,
        )
    except GateError as error:
        print(f"check: {check.id}: {error}", file=sys.stderr)
        return False, str(error)
    writes.append(before != written)
    if entries:
        print(f"check: {check.id}: baseline updated at {destination}")
    else:
        print(f"check: {check.id}: baseline is now empty at {destination}")
    return True, None


def _prune_refusal(prune_id: str, requested: list[str]) -> gate_result.PruneReport:
    reason = "the check did not pass; nothing written"
    print(
        f"check: {prune_id}: prune refused because the check did not "
        "pass; nothing written",
        file=sys.stderr,
    )
    return {"requested": requested, "performed": False, "reason": reason}


def _prune_check_result(
    results: list[CheckResult], prune_id: str
) -> CheckResult:
    return next(item for item in results if item.id == prune_id)


def _prune_allowed(results: list[CheckResult], target: CheckResult) -> bool:
    return (
        not any(result.configuration_error for result in results)
        and target.is_satisfied()
        and target.ratchet is not None
    )


def _prune_active_layer(document: gate_result.RunDocument) -> str | None:
    active = {document["active_layer"], document["layer_order"]["active_layer"]}
    return next((name for name in LAYER_ORDER if name in active), None)


def _later_layer(layer: str | None, active: str | None) -> bool:
    if layer is None or active is None:
        return False
    return LAYER_ORDER.index(layer) > LAYER_ORDER.index(active)


def _prune_would_tighten(result: CheckResult) -> bool:
    ratchet = result.ratchet
    return ratchet is not None and ratchet.satisfied and pruned_entries(ratchet) != ratchet.entries


def _prune_layer(config: Config, identifier: str, previous_layers: dict[str, str]) -> str | None:
    current = config.checks[identifier].layer
    previous = previous_layers.get(identifier)
    return previous if _later_layer(previous, current) else current


def _waiting_prunes(
    results: list[CheckResult], assigned: dict[str, str | None], active: str | None,
) -> list[str]:
    return [
        f"{identifier} ({layer})"
        for identifier, layer in assigned.items() if _later_layer(layer, active)
        and _prune_would_tighten(_prune_check_result(results, identifier))
    ]


def _write_active_prunes(
    config: Config, results: list[CheckResult], requested: list[str],
    targets: list[str], waiting: list[str], active: str | None, writes: list[bool],
) -> gate_result.PruneReport:
    if waiting:
        message = f"{', '.join(waiting)} wait for active layer {active}"
        print(f"check: prune: {message}")
        if not targets and "all" not in requested:
            return {"requested": requested, "performed": False, "reason": message}
    return _write_prune_set(requested, _prune_plan(config, results, targets), writes)


def _perform_prune(
    config: Config, requested: list[str], results: list[CheckResult], writes: list[bool],
    active: str | None, previous_layers: dict[str, str],
) -> gate_result.PruneReport:
    failure = _first_measurement_failure(results)
    if failure is not None:
        return _prune_refusal(failure.id, requested)
    assigned = {identifier: _prune_layer(config, identifier, previous_layers)
                for identifier in _expand_prune_ids(config, requested)}
    targets = [identifier for identifier, layer in assigned.items() if layer == active]
    refusal = _prune_targets_refusal(results, targets, requested)
    if refusal is not None:
        return refusal
    waiting = _waiting_prunes(results, assigned, active)
    return _write_active_prunes(config, results, requested, targets, waiting, active, writes)


def _write_prune_set(
    requested: list[str], plan: list[tuple[CheckDef, Path, list[BaselineEntry]]],
    writes: list[bool],
) -> gate_result.PruneReport:
    for check, destination, entries in plan:
        performed, reason = _write_pruned(check, destination, entries, writes)
        if not performed:
            changed = any(writes)
            return {
                "requested": requested,
                "performed": changed,
                "reason": f"{check.id}: {reason}" if changed else reason,
            }
    return {"requested": requested, "performed": True, "reason": None}


def _prune_targets_refusal(
    results: list[CheckResult], ids: list[str], requested: list[str]
) -> gate_result.PruneReport | None:
    if "all" in requested:
        failure = _first_unsatisfied(results)
        if failure is not None:
            return _prune_refusal(failure.id, requested)
    for identifier in ids:
        if not _prune_allowed(results, _prune_check_result(results, identifier)):
            return _prune_refusal(identifier, requested)
    return None


def _first_measurement_failure(results: list[CheckResult]) -> CheckResult | None:
    for result in results:
        outcome = execution_outcome(result.execution)
        if any((outcome.error, outcome.budget, outcome.signal)):
            return result
    return None


def _first_unsatisfied(results: list[CheckResult]) -> CheckResult | None:
    for result in results:
        if not result.is_satisfied():
            return result
    return None


def _prune_plan(
    config: Config, results: list[CheckResult], ids: list[str],
) -> list[tuple[CheckDef, Path, list[BaselineEntry]]]:
    plan = []
    for identifier in ids:
        check = config.checks[identifier]
        ratchet = _prune_check_result(results, identifier).ratchet
        assert check.baseline is not None and ratchet is not None
        plan.append((check, check.baseline, pruned_entries(ratchet)))
    return plan


def _builtin_failures(results: list[CheckResult]) -> list[str]:
    return [
        result.id
        for result in results
        if result.kind in BUILTIN_RESULT_KINDS
        and not result.is_satisfied()
    ]


def _enforced_failures(results: list[CheckResult]) -> list[str]:
    return [
        result.id
        for result in results
        if result.kind == "check"
        and (result.enforcement == "enforced" or result.execution == "not_run")
        and not result.is_satisfied()
    ]


def _failed_check_ids(results: list[CheckResult]) -> list[str]:
    return _builtin_failures(results) + _enforced_failures(results)


def _failure_entries(
    results: list[CheckResult], obligations: list[gate_result.Obligation]
) -> list[tuple[str, list[str] | None]]:
    """Every reported failure, with its root checks or null when it is a root."""
    by_id = {result.id: result for result in results}
    entries = [
        (identifier, by_id[identifier].caused_by)
        for identifier in _failed_check_ids(results)
    ]
    entries.extend(
        (f"obligation {item['class']} tier {item['tier']}", item["caused_by"])
        for item in obligations
        if item["status"] == "unsatisfied"
    )
    return entries


def _rejection_lines(
    results: list[CheckResult], obligations: list[gate_result.Obligation], *, layer_failed: bool = False,
) -> list[str]:
    """A consequences line when there is one, then the rejection summary."""
    entries = _failure_entries(results, obligations)
    roots: list[str] = []
    consequences: list[str] = []
    for name, caused_by in entries:
        if caused_by is None:
            roots.append(name)
        else:
            consequences.append(f"{name} because {', '.join(caused_by)}")
    lines = []
    if layer_failed:
        roots.append("layer order")
    if consequences:
        lines.append(f"check: consequences ({'; '.join(consequences)})")
    lines.append(f"check: failed ({', '.join(roots)})")
    return lines


def _assign_causes(config: Config, results: list[CheckResult]) -> None:
    causes = gate_result.check_causes(config, results)
    for result in results:
        result.caused_by = causes[result.id]


def _result_document(
    root: Path,
    config: Config,
    decision: str,
    results: list[CheckResult],
    obligations: list[gate_result.Obligation],
    prune: gate_result.PruneReport,
    selected: list[str] | None = None,
) -> gate_result.RunDocument:
    identity = gate_result.consumer_identity(root)
    document: gate_result.RunDocument = {
        "schema": 3,
        "gate_version": gate_result.gate_version(),
        "revision": identity["revision"],
        "dirty": identity["dirty"],
        "policy_sha256": config.policy_sha256,
        "decision": decision,
        "checks": [result.to_json() for result in results],
        "obligations": obligations,
        "prune": prune,
    }
    if selected is not None:
        document["selected"] = list(selected)
    return document


def _prune_id_problem(config: Config, prune_id: str) -> str | None:
    if prune_id == "all":
        return None
    if prune_id not in config.checks:
        return (
            f"check: unknown check {prune_id!r}; known checks: "
            f"{', '.join(config.checks) or 'none'}"
        )
    if config.checks[prune_id].baseline is None:
        return f"check: {prune_id}: no baseline to prune"
    return None


def _prune_request_problem(config: Config, requested: list[str]) -> str | None:
    for identifier in requested:
        problem = _prune_id_problem(config, identifier)
        if problem is not None:
            return problem
    return None


def _expand_prune_ids(config: Config, requested: list[str]) -> list[str]:
    return list(dict.fromkeys(
        choice for identifier in requested for choice in _prune_choices(config, identifier)
    ))


def _prune_choices(config: Config, identifier: str) -> list[str]:
    if identifier == "all":
        return [check.id for check in config.checks.values() if check.baseline is not None]
    return [identifier]


def _inventory_check(root: Path, config: Config) -> tuple[CheckResult, list[str], dict[str, str], int]:
    print("check: inventory", flush=True)
    (
        inventory_code,
        files,
        classes,
        inventory_messages,
        inventory_execution,
        inventory_duration,
        argv,
    ) = _run_inventory(root, config)
    result = _builtin_result(
        "inventory",
        ok=inventory_code == 0,
        duration_seconds=inventory_duration,
        messages=inventory_messages,
        execution=inventory_execution,
        argv=argv,
    )

    return result, files, classes, inventory_code


def _hygiene_check(root: Path, config: Config) -> CheckResult:
    print("check: hygiene", flush=True)
    hygiene_start = time.monotonic()
    hygiene = hygiene_result(root, config)
    for message in hygiene.messages:
        print(message, file=sys.stderr)
    if hygiene.ok:
        print(hygiene.summary)
    return _builtin_result(
        "hygiene",
        ok=hygiene.ok,
        duration_seconds=time.monotonic() - hygiene_start,
        messages=hygiene.messages,
        execution=hygiene.execution,
        argv=hygiene.argv,
    )

DECISION_MESSAGES = {
    "accepted": "check: passed",
    "accepted_with_exceptions": "check: passed with exceptions",
    "partial": "check: partial run passed",
}


def _print_unevaluated_obligations(obligations: list[gate_result.Obligation]) -> None:
    unevaluated = [
        f"{json.dumps(item['class'])} tier {item['tier']}"
        for item in obligations
        if item["status"] == "not_evaluated"
    ]
    if unevaluated:
        print(f"check: obligations not evaluated ({', '.join(unevaluated)})", flush=True)


def _print_layer_order(document: gate_result.RunDocument) -> bool:
    order = document["layer_order"]
    for removed in order["removed_checks"]:
        print(f"check: layer order removed check: {removed}", file=sys.stderr)
    for refusal in order["refusals"]:
        print(f"check: layer order refused: {refusal}", file=sys.stderr)
    if order["status"] == "not_measured":
        print(f"check: layer order not measured ({order['reason']})", file=sys.stderr)
    return _order_refused(order)


def _print_failing_layers(document: gate_result.RunDocument) -> None:
    failing = [str(row["name"]) for row in document["layers"] if row["failing"]]
    if len(failing) > 1:
        first, *later = failing
        print(f"check: first failing layer {first}; findings in {', '.join(later)} wait for {first}",
              file=sys.stderr)


def _print_pass_summary(decision: str, results: list[CheckResult]) -> None:
    omitted = sum(result.outcome == NOT_APPLICABLE for result in results)
    verdict = DECISION_MESSAGES[decision]
    if omitted:
        joiner = " and" if decision == "accepted_with_exceptions" else " with"
        verdict = f"{verdict}{joiner} {omitted} not applicable"
    print(f"{verdict} ({len(results) - omitted} checks)", flush=True)


def _print_check_report(
    document: gate_result.RunDocument, results: list[CheckResult], notices: list[str],
) -> None:
    decision = document["decision"]
    obligations = document["obligations"]
    _print_unevaluated_obligations(obligations)
    layer_failed = _print_layer_order(document)
    if decision == "rejected":
        _print_failing_layers(document)
    if notices:
        print(*notices, sep="\n", file=sys.stderr)
    elif decision == "error":
        print(f"check: error: {document.get('error')}", file=sys.stderr)
    elif decision == "rejected":
        print(*_rejection_lines(results, obligations, layer_failed=layer_failed), sep="\n", file=sys.stderr)
    else:
        _print_pass_summary(decision, results)


def _decision_exit_code(decision: str, prune_ids: list[str], prune: gate_result.PruneReport) -> int:
    if decision == "error":
        return 2
    if decision not in DECISION_MESSAGES:
        return 1
    return 1 if prune_ids and not prune["performed"] else 0


def _check_decision(
    results: list[CheckResult],
    obligations: list[gate_result.Obligation],
    partial: bool,
) -> tuple[str, str | None]:
    for result in results:
        if result.configuration_error:
            return "error", result.reason
    if any(result.execution == "not_run" for result in results):
        return "rejected", None
    return gate_result.decision(results, obligations, partial=partial), None


_FULL_MEASUREMENT_REASONS = {
    AdapterName.COMMAND: "command runtime dependencies have no measurement contract",
    AdapterName.PYTHON_TESTS: "Python suite runtime dependencies have no measurement contract",
    AdapterName.ELISP_TESTS: "ERT suite runtime dependencies have no measurement contract",
    AdapterName.LINT: "lint configuration and Emacs load inputs require the full batch",
    AdapterName.TYPES: "mypy requires the full Python batch and its imports",
    AdapterName.CLONES: "the pinned detector requires the complete clone corpus",
}


def _full_measurement_reason(result: CheckResult) -> str | None:
    if result.execution == "not_run" or result.outcome == NOT_APPLICABLE:
        return None
    return _FULL_MEASUREMENT_REASONS.get(result.adapter)


def _bounded_graph_result(result: CheckResult, scope: CheckScope) -> None:
    measurement = result.measurement
    if measurement is not None:
        if measurement.get("unresolved") or measurement.get("reader_refusals"):
            scope.reasons.append(f"{result.id}: unresolved dependencies require full graph work")
        result.measurement = bounded_graph_report(measurement)
    selection = result.report_fields.get("selection")
    if selection:
        report = mapping(selection, "selection")
        report["selected_count"] = len(mapping(report["selected"], "selected"))
        report["selected"] = {}


def _bounded_results(results: list[CheckResult], scope: CheckScope) -> None:
    for result in results:
        reason = _full_measurement_reason(result)
        if reason:
            scope.reasons.append(f"{result.id}: {reason}")
        if result.adapter == "module-contracts" or _read_only_graph_check(result.adapter):
            _bounded_graph_result(result, scope)


def _finalize_check(
    root: Path, config: Config, results: list[CheckResult],
    prune_ids: list[str], selected: list[str] | None, scope: CheckScope,
) -> tuple[int, gate_result.RunDocument]:
    partial = selected is not None
    _assign_causes(config, results)
    obligations = gate_result.obligations(config, results, partial=partial)
    prune_document: gate_result.PruneReport = {"requested": prune_ids, "performed": False, "reason": None}
    decision, configuration_error = _check_decision(results, obligations, partial)
    exit_code = _decision_exit_code(decision, [], prune_document)
    if scope.name == "targeted":
        _bounded_results(results, scope)
    document = _result_document(
        root, config, decision, results, obligations, prune_document, selected,
    )
    if configuration_error is not None:
        document["error"] = configuration_error
    gate_result.add_scope(document, scope)
    return exit_code, document


def _reject_unknown_checks(config: Config, identifiers: list[str]) -> None:
    known = list(config.checks)
    if config.module_contracts:
        known.insert(0, MODULE_CONTRACTS_ID)
    for identifier in identifiers:
        if identifier not in known:
            raise UsageError(
                f"qg.py check: unknown check {identifier!r}; known checks: {', '.join(known) or 'none'}"
            )


def _selected_check_ids(config: Config, only_ids: list[str] | None) -> list[str] | None:
    if only_ids is None:
        return None
    _require_distinct("check", only_ids)
    _reject_unknown_checks(config, only_ids)
    selected = _needed_order(config, [config.checks[name] for name in only_ids if name in config.checks])
    if MODULE_CONTRACTS_ID in only_ids:
        selected.insert(0, MODULE_CONTRACTS_ID)
    return selected


def _run_builtins(
    root: Path, config: Config, results: list[CheckResult], ledger: LedgerRun | None,
) -> tuple[list[str], dict[str, str], int]:
    with _dispatch_attempt(ledger, "inventory"):
        inventory, files, classes, code = _inventory_check(root, config)
        results.append(inventory)
    with _dispatch_attempt(ledger, "hygiene"):
        results.append(_hygiene_check(root, config))
    return files, classes, code


def _check_command(
    root: Path, config: Config, prune_ids: list[str], selected: list[str] | None,
    scope: CheckScope, results: list[CheckResult], ledger: LedgerRun | None,
) -> tuple[int, gate_result.RunDocument]:
    files, classes, code = _run_builtins(root, config, results, ledger)
    configured = None if selected is None else [name for name in selected if name in config.checks]
    _run_policy_checks(
        root, config, files, classes, code, configured, base_override=scope.judged,
        module_contracts=config.module_contracts, results=results, ledger=ledger,
    )
    return _finalize_check(root, config, results, prune_ids, selected, scope)


@contextlib.contextmanager
def _check_trust(trust: Trust | None) -> Iterator[None]:
    if trust is None:
        yield
        return
    try:
        yield
    except BaseException as error:
        try:
            trust.close()
        except Exception as cleanup_error:
            error.add_note(str(cleanup_error))
        raise
    else:
        trust.close()


def _check_output(json_output: bool) -> contextlib.AbstractContextManager[object]:
    return contextlib.redirect_stdout(sys.stderr) if json_output else contextlib.nullcontext()


def _check_diff_reference(check: CheckDef | None) -> str | None:
    return check.diff_reference if check is not None else None


def _policy_diff_references(config: Config, selected: list[str] | None) -> Iterable[str]:
    if config.shared_base is not None:
        yield config.shared_base
    identifiers = config.checks if selected is None else selected
    for identifier in identifiers:
        if base := _check_diff_reference(config.checks.get(identifier)):
            yield base


def _advisory_selection(config: Config, layer: str | None) -> list[CheckDef]:
    return [check for check in config.checks.values() if check.enforcement == "advisory"
            and (layer is None or check.layer == layer)]


def _ensure_advisory_suites_allowed(config: Config, order: list[str]) -> None:
    if os.environ.get("QG_AGENT") == "1":
        refused = [name for name in order if _check_descriptor(config.checks[name]).runs_suite]
        if refused:
            raise UsageError(f"advisory debt: suite checks unavailable with QG_AGENT=1: {', '.join(refused)}")


def advisory_results(
    root: Path, config: Config, *, base_override: DiffBaseOverride | None = None, layer: str | None = None,
) -> list[CheckResult]:
    selected = _advisory_selection(config, layer)
    if not selected:
        return []
    order = _needed_order(config, selected)
    _ensure_advisory_suites_allowed(config, order)
    if base_override is None:
        base_override = resolve_diff_base(root)
    base_override.pin(root, _policy_diff_references(config, order))
    _, files, classes, code = _inventory_check(root, config)
    if code:
        raise GateError(f"advisory debt: cannot measure {root}: inventory failed")
    return _run_policy_checks(root, config, files, classes, code, order, base_override=base_override)


def revision_advisories(root: Path, sha: str, config: Config) -> list[CheckResult]:
    if not any(check.enforcement == "advisory" for check in config.checks.values()):
        return []
    with revision_tree(root, sha) as checkout, revision_staging_area() as temporary:
        _, historical, _, _ = read_revision_config(
            root, sha, temporary, sha=sha, candidate_root=checkout, historical=True,
        )
        parent = first_parent(checkout, sha)
        choice = DiffBaseOverride(base=DiffBase(parent, "parent") if parent is not None else None)
        return advisory_results(checkout, replace(historical, root=checkout), base_override=choice)


def _order_result(
    status: str, *, base: DiffBase | None = None, active: gate_result.LayerDebt | None = None,
    reason: str | None = None, refusals: list[str] | None = None,
) -> gate_result.LayerOrderReport:
    return {
        "status": status, "base": base.measurement() if base is not None else None,
        "active_layer": active.name if active is not None else None,
        "reason": reason, "refusals": refusals or [], "removed_checks": [],
    }


def _order_refused(order: gate_result.LayerOrderReport) -> bool:
    return order["status"] == "fail" or (order["status"] == "not_measured" and order["base"] is not None)


def _compare_layer_order(
    root: Path, base: DiffBase, config: Config, baselines: gate_result.Baselines, *, prune: bool,
) -> gate_result.LayerOrderReport:
    if not revision_has_policy(root, base.commit):
        return _order_result("pass", base=base)
    removed: dict[str, str] = {}
    try:
        with revision_tree(root, base.commit) as checkout, revision_staging_area() as temporary:
            _, previous, _, removed = read_revision_config(
                root, base.commit, temporary, sha=base.commit, candidate_root=checkout, historical=True,
            )
            stored = gate_result.baseline_entries(previous)
        bounds = gate_result.compare_layer_bounds(previous, stored, config, baselines)
        order = _judge_base_bounds(root, base, previous, stored, bounds, prune=prune)
    except GateError as error:
        if isinstance(error, RevisionPolicyError):
            removed = error.removed_checks
        order = _order_result("not_measured", base=base, reason=str(error))
    order["removed_checks"] = [
        f"{name} (adapter {adapter} no longer registered)" for name, adapter in removed.items()
    ]
    return order


def _judge_base_bounds(
    root: Path, base: DiffBase, previous: Config, stored: gate_result.Baselines,
    bounds: tuple[list[gate_result.Reduction], list[str]], *, prune: bool,
) -> gate_result.LayerOrderReport:
    reductions, growth = bounds
    if not reductions and not prune:
        return _order_result("fail" if growth else "pass", base=base, refusals=growth)
    findings = revision_advisories(root, base.commit, previous)
    rows = gate_result.layer_ledger(previous, stored, findings)
    order = _judge_layer_changes(base, reductions, growth, rows, prune=prune)
    if prune:
        order["base_layers"] = _base_baseline_layers(rows)
    return order


def _base_baseline_layers(rows: tuple[gate_result.LayerDebt, ...]) -> dict[str, str]:
    return {identifier: row.name for row in rows
            for identifier, count in row.baseline_entries.items() if count}


def _judge_layer_changes(
    base: DiffBase, reductions: list[gate_result.Reduction], growth: list[str],
    rows: tuple[gate_result.LayerDebt, ...], *, prune: bool,
) -> gate_result.LayerOrderReport:
    active = gate_result.active_layer(rows)
    blocked = growth + gate_result.layer_refusals(reductions, rows)
    if blocked:
        return _order_result("fail", base=base, active=active, refusals=blocked)
    missing = gate_result.unmeasured_before(rows, reductions, include_active=prune)
    if missing:
        reason = f"advisory findings at {base.commit} unavailable for {', '.join(missing)}"
        return _order_result("not_measured", base=base, active=active, reason=reason)
    return _order_result("pass", base=base, active=active)


def _has_debt_checks(config: Config) -> bool:
    return any(check.baseline is not None or check.enforcement == "advisory"
               for check in config.checks.values())


def _layer_order(
    root: Path, config: Config, baselines: gate_result.Baselines | None, choice: DiffBaseOverride,
    *, prune: bool,
) -> gate_result.LayerOrderReport:
    base, unavailable = layer_diff_base(root, choice)
    if base is None:
        if _has_debt_checks(config):
            return _order_result("not_measured", reason=unavailable)
        return _order_result("pass")
    if baselines is None:
        return _order_result("not_measured", base=base, reason="candidate baselines are invalid")
    return _compare_layer_order(root, base, config, baselines, prune=prune)


def _run_check_engine(
    root: Path, config: Config, requested: list[str], only_ids: list[str] | None,
    scope: CheckScope, json_output: bool, ledger: LedgerRun | None, results: list[CheckResult],
) -> tuple[int, gate_result.RunDocument]:
    problem = _prune_request_problem(config, requested)
    if problem is not None:
        code, document = _prune_option_error(config, requested, problem)
        gate_result.add_scope(document, scope)
        return code, document
    selected = _selected_check_ids(config, only_ids)
    scope.judged.pin(root, _policy_diff_references(config, selected))
    day = datetime.date.today()
    scope.evaluation_date = day.isoformat()
    if ledger is not None:
        _begin_ledger(ledger, root, selected, scope)
    token = RUN_DATE.set(day)
    try:
        with _check_output(json_output):
            code, document = _check_with_layers(root, config, requested, selected, scope, results, ledger)
            base = gate_result.change_cost_base(scope)
            if base is not None:
                document["change_cost"] = measure_change_cost(root, base, document["revision"])
            document["history"] = measure_history(root, config.history, document["revision"], results)
            return code, document
    finally:
        RUN_DATE.reset(token)


def _check_with_layers(
    root: Path, config: Config, requested: list[str], selected: list[str] | None, scope: CheckScope,
    results: list[CheckResult], ledger: LedgerRun | None,
) -> tuple[int, gate_result.RunDocument]:
    baselines = None
    with contextlib.suppress(GateError):
        baselines = gate_result.baseline_entries(config)
    order = _layer_order(root, config, baselines, scope.judged, prune=bool(requested))
    code, document = _check_command(root, config, requested, selected, scope, results, ledger)
    rows = gate_result.layer_ledger(config, baselines or {}, results)
    gate_result.add_layer_report(document, rows)
    document["layer_order"] = order
    if code == 2:
        return code, document
    if scope.judged.error is not None and order["status"] == "not_measured":
        document["decision"] = "error"
        document["error"] = order["reason"]
        return 2, document
    if _order_refused(order):
        document["decision"] = "rejected"
        return 1, document
    return code, document


def _append_check_evidence(
    config: Config, ledger: LedgerRun, results: list[CheckResult], document: gate_result.RunDocument,
    end: gate_result.ConsumerIdentity, status: int | None, termination: str | None = None,
) -> None:
    assert ledger.run_id is not None
    version = document["gate_version"] if "gate_version" in document else gate_result.gate_version()
    record = gate_result.ledger_record(
        run_id=ledger.run_id, start=ledger.start, end=end,
        version=version, digest=config.policy_sha256, selected=ledger.selected, scope=ledger.scope,
        results=results, interrupted=ledger.interrupted, document=document,
        status=status, termination=termination,
    )
    gate_result.append_ledger(ledger.destination, ledger.supplied, record)


def _unwind_identity(root: Path, error: BaseException) -> gate_result.ConsumerIdentity:
    if not isinstance(error, GitInspectionError):
        try:
            return gate_result.consumer_identity(root, strict=True)
        except GitInspectionError as sample_error:
            error.add_note(str(sample_error))
    return gate_result.unknown_identity()


def _append_during_unwind(
    root: Path, config: Config, ledger: LedgerRun | None, results: list[CheckResult],
    document: gate_result.RunDocument, error: BaseException,
) -> None:
    if ledger is None or ledger.run_id is None:
        return
    status = error.exit_code if isinstance(error, GateError) else None
    if isinstance(error, GitInspectionError):
        document = {"gate_version": "unknown: verification did not complete", **document}
    try:
        end = _unwind_identity(root, error)
        _append_check_evidence(config, ledger, results, document, end, status, type(error).__name__)
    except Exception as append_error:
        error.add_note(str(append_error))


def _publish_check(
    document: gate_result.RunDocument, results: list[CheckResult], notices: list[str], json_output: bool,
) -> None:
    sys.stdout.flush()
    sys.stderr.flush()
    if json_output:
        print(json.dumps(document, indent=2, allow_nan=False), flush=True)
    if results:
        with _check_output(json_output):
            if cost := document.get("change_cost"):
                print(gate_result.change_cost_line(cost), flush=True)
            if document["scope"] == "targeted" and document["widening_reasons"]:
                reasons = ", ".join(document["widening_reasons"])
                print(f"check: targeted widening ({reasons})", flush=True)
            _print_check_report(document, results, notices)
            _print_record_report(document.get("record"))


def _print_record_report(record: gate_result.RecordReport | None) -> None:
    if record is None:
        return
    for identifier, count in record["entries"].items():
        noun = "entry" if count == 1 else "entries"
        print(f"check: {identifier}: recorded {count} {noun}", flush=True)


def _check_scope(
    root: Path, scope: CheckScope | None, only: list[str] | None, prune: list[str], *, recording: bool,
) -> CheckScope:
    if scope is None:
        scope = requested_scope(only=only, prune=bool(prune), full=recording)
        resolve_scope(root, scope, None, None)
    if recording:
        return replace(scope, name="record")
    return replace(scope, name="prune") if prune else scope


def _execute_check_run(
    root: Path, config: Config, requested: list[str], only_ids: list[str] | None,
    scope: CheckScope, json_output: bool, ledger: LedgerRun | None, results: list[CheckResult],
    trust: Trust | None, notices: list[str],
) -> tuple[int, gate_result.RunDocument]:
    document: gate_result.RunDocument = {}
    try:
        with _check_trust(trust):
            active = trust.activate() if trust is not None else contextlib.nullcontext()
            with active:
                code, document = _run_check_engine(
                    root, config, requested, only_ids, scope, json_output, ledger, results,
                )
            if trust is not None:
                code, document = trust.finish(code, document, notices=notices)
    except BaseException as error:
        _append_during_unwind(root, config, ledger, results, document, error)
        raise
    return code, document


def _sample_ledger_end(
    root: Path, config: Config, ledger: LedgerRun | None,
    results: list[CheckResult], document: gate_result.RunDocument,
) -> gate_result.ConsumerIdentity | None:
    if ledger is None or ledger.run_id is None:
        return None
    try:
        return gate_result.consumer_identity(root, strict=True)
    except GitInspectionError as error:
        _append_during_unwind(root, config, ledger, results, document, error)
        raise


def _finish_prune(
    config: Config, requested: list[str], results: list[CheckResult],
    document: gate_result.RunDocument, code: int, json_output: bool,
    ledger: LedgerRun | None, writes: list[bool],
) -> int:
    if not requested or not results:
        return code
    _prepare_baseline_ledger(ledger)
    if code == 2:
        document["prune"]["reason"] = document.get("error", "check failed")
        return code
    order = document["layer_order"]
    with _check_output(json_output):
        if _order_refused(order):
            document["prune"]["reason"] = "layer order unavailable or refused"
            return code
        active = _prune_active_layer(document)
        previous_layers = order.get("base_layers", {})
        prune = _perform_prune(config, requested, results, writes, active, previous_layers)
    document["prune"] = prune
    return _pruned_result(config, requested, results, document, prune, writes)


def _pruned_result(
    config: Config, requested: list[str], results: list[CheckResult], document: gate_result.RunDocument,
    prune: gate_result.PruneReport, writes: list[bool],
) -> int:
    if any(writes):
        rows = gate_result.layer_ledger(config, gate_result.baseline_entries(config), results)
        gate_result.add_layer_report(document, rows)
    if prune["performed"] and prune["reason"] is not None:
        return 2
    return _decision_exit_code(document["decision"], requested, prune)


def _prepare_baseline_ledger(ledger: LedgerRun | None) -> None:
    if ledger is not None:
        gate_result.prepare_ledger(ledger.destination, ledger.supplied)


def _record_ratchet(check: CheckDef, result: CheckResult, reason: str) -> list[BaselineEntry]:
    if result.ratchet is None:
        raise GateError(f"{check.id}: missing ratchet measurement")
    descriptor = check.descriptor
    assert descriptor is not None
    try:
        return recorded_entries(result.ratchet, reason, extras=descriptor.extras)
    except GateError as error:
        raise GateError(f"{check.id}: {error}") from error


def _record_check(check: CheckDef | None, result: CheckResult, reason: str) -> list[BaselineEntry]:
    if not result.completed_with_verdict():
        raise GateError(f"{result.id}: incomplete measurement ({result.outcome})")
    if check is not None and check.baseline is not None:
        return _record_ratchet(check, result, reason)
    if gate_result.advisory_findings(result):
        raise GateError(f"{result.id}: has findings but no baseline key in the policy")
    return []


def _record_candidates(
    config: Config, layer: str, reason: str, results: list[CheckResult],
) -> gate_result.Baselines:
    by_id = {result.id: result for result in results}
    candidates = {}
    for identifier, assigned in gate_result._configured_layers(config).items():
        if assigned == layer:
            additions = _record_check(config.checks.get(identifier), by_id[identifier], reason)
            if additions:
                candidates[identifier] = additions
    return candidates


def _stage_record(
    check: CheckDef, measured: list[BaselineEntry], additions: list[BaselineEntry],
    staging: contextlib.ExitStack,
) -> tuple[Path, Path, Path, bytes]:
    destination = check.baseline
    assert destination is not None
    original = read_regular(destination.parent, destination.name)
    if original is None:
        raise GateError(f"{check.id}: expected an existing regular baseline at {destination}")
    directory = Path(staging.enter_context(tempfile.TemporaryDirectory(
        prefix=f".{destination.name}.", dir=destination.parent,
    )))
    backup, replacement = directory / "original", directory / "recorded"
    os.link(destination, backup, follow_symlinks=False)
    if gate_result._baseline_entries(check) != measured:
        raise GateError(f"{check.id}: baseline changed after measurement")
    write_baseline(
        replacement, [*measured, *additions], check_id=check.id, metric_version=check.metric_version,
    )
    return destination, backup, replacement, original


def _write_recorded(
    config: Config, results: list[CheckResult], candidates: gate_result.Baselines,
) -> None:
    with contextlib.ExitStack() as staging:
        plan = []
        for result in results:
            if result.id in candidates:
                assert result.ratchet is not None
                plan.append(_stage_record(config.checks[result.id], result.ratchet.entries,
                                          candidates[result.id], staging))
        _publish_recorded(plan)


def _publish_recorded(plan: list[tuple[Path, Path, Path, bytes]]) -> None:
    with contextlib.ExitStack() as rollback:
        for destination, backup, replacement, original in plan:
            if (not os.path.samestat(destination.lstat(), backup.lstat())
                    or read_regular(destination.parent, destination.name) != original):
                raise GateError(f"{destination}: baseline changed before publication")
            os.replace(replacement, destination)
            rollback.callback(os.replace, backup, destination)
        rollback.pop_all()


def _finish_record(
    config: Config, request: tuple[str, str], results: list[CheckResult],
    document: gate_result.RunDocument, code: int, ledger: LedgerRun | None, writes: list[bool],
) -> int:
    layer, reason = request
    record: gate_result.RecordReport = {"layer": layer, "entries": {}, "reason": None}
    document["record"] = record
    _prepare_baseline_ledger(ledger)
    if code == 2:
        record["reason"] = document["error"]
        return code
    try:
        candidates = _record_candidates(config, layer, reason, results)
        _write_recorded(config, results, candidates)
    except (GateError, OSError, UnicodeError) as error:
        record["reason"] = str(error)
        print(f"check: record {layer}: {error}", file=sys.stderr)
        return 1
    record["entries"] = {identifier: len(entries) for identifier, entries in candidates.items()}
    if candidates:
        writes.append(True)
    return 0


def _finish_ledger(
    config: Config, ledger: LedgerRun, results: list[CheckResult], document: gate_result.RunDocument,
    end: gate_result.ConsumerIdentity, code: int, writes: list[bool],
) -> int:
    if any(writes):
        end["dirty"] = True
    try:
        _append_check_evidence(config, ledger, results, document, end, code)
    except UsageError as error:
        if not writes:
            raise
        if "record" not in document:
            document["prune"]["performed"] = True
        document["decision"] = "error"
        document["error"] = str(error)
        return error.exit_code
    return code


def command_check(
    root: Path,
    config: Config,
    *,
    json_output: bool = False,
    prune_ids: list[str] | None = None,
    only_ids: list[str] | None = None,
    trust: Trust | None = None,
    scope: CheckScope | None = None,
    ledger_path: str | None = None,
    record: tuple[str, str] | None = None,
) -> int:
    requested = prune_ids or []
    scope = _check_scope(root, scope, only_ids, requested, recording=record is not None)
    ledger = LedgerRun(Path.cwd() / ledger_path, ledger_path) if ledger_path is not None else None
    results: list[CheckResult] = []
    notices: list[str] = []
    code, document = _execute_check_run(
        root, config, requested, only_ids, scope, json_output, ledger, results,
        trust, notices,
    )
    end = _sample_ledger_end(root, config, ledger, results, document)
    writes: list[bool] = []
    if record is None:
        code = _finish_prune(config, requested, results, document, code, json_output, ledger, writes)
    else:
        code = _finish_record(config, record, results, document, code, ledger, writes)
    if end is not None:
        assert ledger is not None
        code = _finish_ledger(config, ledger, results, document, end, code, writes)
    _publish_check(document, results, notices, json_output)
    return code
