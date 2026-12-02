"""Find production files revised alongside several other modules."""
from __future__ import annotations

import time
from collections import defaultdict
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from pathlib import Path

from . import history, languages, module_graph, policy, ratchet
from .adapter_core import AdapterContext, AdapterDescriptor
from .files import InventoryClasses
from .gate_result import CheckResult, RatchetRecord, finish_ratchet, load_check_baseline, ratchet_error
from .languages import is_native_test_path
from .languages import shape_suites as _shape_suites
from .policy import MODULES_KEY, IntegerBounds, ParsedSpec, RawTable, baseline_path, config_error, integer


@dataclass
class _FileWindow:
    revisions: int = 0
    sweeps_skipped: int = 0
    modules: set[str] = field(default_factory=set)

    def record(self, modules: set[str], owner: str, spec: _SharedFilesSpec) -> bool:
        """Record a revision or a skipped sweep, and report when the window is full."""
        if len(modules) > spec.sweep:
            self.sweeps_skipped += 1
            return False
        self.revisions += 1
        self.modules.update(modules - {owner})
        return self.revisions == spec.window


def _coupled_modules(
    changesets: Iterable[frozenset[str]],
    owners: Mapping[str, str],
    production: frozenset[str],
    spec: _SharedFilesSpec,
) -> dict[str, _FileWindow]:
    remaining = set(production)
    coupled: dict[str, _FileWindow] = defaultdict(_FileWindow)
    for changed in changesets:
        active = changed & remaining
        if not active:
            continue
        modules = {owners[path] for path in changed & owners.keys()}
        for path in active:
            if coupled[path].record(modules, owners[path], spec):
                remaining.remove(path)
    return coupled


def _finding(path: str, window: _FileWindow, spec: _SharedFilesSpec) -> ratchet.Finding:
    others = sorted(window.modules)
    count = len(others)
    sweeps = "sweep" if window.sweeps_skipped == 1 else "sweeps"
    message = (f"{path} co-changed with {count} other modules (threshold {spec.modules}): "
               f"{', '.join(others)}. {window.sweeps_skipped} {sweeps} skipped in the window. "
               "Keep registration beside each module.")
    measurement = {
        policy.MODULES_KEY: others, "threshold": spec.modules, "window": spec.window,
        "sweeps_skipped": window.sweeps_skipped,
    }
    return ratchet.Finding(
        f"{path}:shared-file", count, message, measurement, (ratchet.Location(path, 1, 1),),
    )


def _findings(coupled: dict[str, _FileWindow], spec: _SharedFilesSpec) -> list[ratchet.Finding]:
    return [_finding(path, window, spec) for path, window in sorted(coupled.items())
            if len(window.modules) >= spec.modules]


def _run(context: AdapterContext, *, test_suites: frozenset[str]) -> CheckResult:
    """Evaluate the full production inventory and ratchet distinct co-changing module counts."""
    start = time.monotonic()
    check = context.check
    spec = check.spec
    assert isinstance(spec, _SharedFilesSpec)
    assert isinstance(context.classes, InventoryClasses)
    owners = module_graph.folder_ownership(context.config.modules, context.classes.code_paths)
    production = frozenset(path for path in owners if not is_native_test_path(path, test_suites))
    try:
        entries = load_check_baseline(check)
        coupled = _coupled_modules(history.changesets(context.root), owners, production, spec)
    except policy.GateError as error:
        return ratchet_error(check, start, context.prefix, error)
    findings = _findings(coupled, spec)
    measurement = {
        "value": len(findings), "threshold": 0, "window": spec.window, policy.MODULES_KEY: spec.modules,
        "sweep": spec.sweep,
    }
    return finish_ratchet(
        check, context.prefix, start, f"{len(production)} production files measured",
        record=RatchetRecord(
            findings=findings, entries=entries, domain=ratchet.Domain.all(), measurement=measurement,
        ),
    )


@dataclass(frozen=True)
class _SharedFilesSpec:
    """Hold the per-file history window, module threshold, and sweep cutoff."""

    window: int
    modules: int
    sweep: int


def _parse_shared_files(raw: RawTable, root: Path, path: Path, key: str) -> ParsedSpec:
    """Require explicit positive cutoffs and read the optional hotspot baseline."""
    positive = IntegerBounds(minimum=1)
    window = integer(raw, "window", path, f"{key}.window", bounds=positive)
    modules = integer(raw, MODULES_KEY, path, f"{key}.{MODULES_KEY}", bounds=positive)
    sweep = integer(raw, "sweep", path, f"{key}.sweep", bounds=IntegerBounds(minimum=modules + 1))
    spec = _SharedFilesSpec(window=window, modules=modules, sweep=sweep)
    if raw.get("direction") == "min":
        raise config_error(path, f"{key}.direction", "'max'", "'min'")
    return ParsedSpec(spec, "shared-files/1", ("static",), threshold=0,
                      baseline=baseline_path(raw, root, path, key))


def _run_shared_files(context: AdapterContext) -> CheckResult:
    suites = _shape_suites(context, languages.LISP) | _shape_suites(context, languages.BASH)
    return _run(context, test_suites=suites)


ADAPTER = AdapterDescriptor(
    policy.AdapterName.SHARED_FILES,
    ("window", policy.MODULES_KEY, "sweep", "baseline"),
    _parse_shared_files,
    _run_shared_files,
    location_coverage="complete",
    default_direction="max",
    runs_suite=False,
    measures="history",
    layer=policy.ARCHITECTURE_LAYER,
    advisory_context_adapters=(policy.AdapterName.ELISP_TESTS,),
)
