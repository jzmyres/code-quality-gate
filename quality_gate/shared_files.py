"""Find production files revised alongside several other modules."""
from __future__ import annotations

import time
from collections import Counter, defaultdict
from collections.abc import Iterable, Mapping

from . import history, module_graph, policy, ratchet
from .files import InventoryClasses
from .gate_result import (
    AdapterContext, CheckResult, RatchetRecord, finish_ratchet, load_check_baseline, ratchet_error,
)
from .languages import is_native_test_path


def _coupled_modules(
    changesets: Iterable[frozenset[str]], owners: Mapping[str, str], production: frozenset[str], window: int,
) -> dict[str, set[str]]:
    revisions: Counter[str] = Counter()
    remaining = set(production)
    coupled: dict[str, set[str]] = defaultdict(set)
    for changed in changesets:
        active = changed & remaining
        if not active:
            continue
        modules = {owners[path] for path in changed & owners.keys()}
        for path in active:
            revisions[path] += 1
            coupled[path].update(modules - {owners[path]})
            if revisions[path] == window:
                remaining.remove(path)
    return coupled


def _finding(path: str, modules: set[str], spec: policy.SharedFilesSpec) -> ratchet.Finding:
    others = sorted(modules)
    count = len(others)
    message = (f"{path} co-changed with {count} other modules (threshold {spec.modules}): "
               f"{', '.join(others)}. Keep registration beside each module.")
    return ratchet.Finding(
        f"{path}:shared-file", count, message,
        {policy.MODULES_KEY: others, "threshold": spec.modules, "window": spec.window},
        (ratchet.Location(path, 1, 1),),
    )


def _findings(coupled: dict[str, set[str]], spec: policy.SharedFilesSpec) -> list[ratchet.Finding]:
    return [_finding(path, modules, spec) for path, modules in sorted(coupled.items())
            if len(modules) >= spec.modules]


def run(context: AdapterContext, *, test_suites: frozenset[str]) -> CheckResult:
    """Evaluate the full production inventory and ratchet distinct co-changing module counts."""
    start = time.monotonic()
    check = context.check
    spec = check.spec
    assert isinstance(spec, policy.SharedFilesSpec)
    assert isinstance(context.classes, InventoryClasses)
    owners = module_graph.folder_ownership(context.config.modules, context.classes.code_paths)
    production = frozenset(path for path in owners if not is_native_test_path(path, test_suites))
    try:
        entries = load_check_baseline(check)
        coupled = _coupled_modules(history.changesets(context.root), owners, production, spec.window)
    except policy.GateError as error:
        return ratchet_error(check, start, context.prefix, error)
    findings = _findings(coupled, spec)
    measurement = {
        "value": len(findings), "threshold": 0, "window": spec.window, policy.MODULES_KEY: spec.modules,
    }
    return finish_ratchet(
        check, context.prefix, start, f"{len(production)} production files measured",
        record=RatchetRecord(
            findings=findings, entries=entries, domain=ratchet.Domain.all(), measurement=measurement,
        ),
    )
