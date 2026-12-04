"""Measure the cost and reliability of observations across judged runs."""
from __future__ import annotations

import hashlib
import time
from collections import Counter
from dataclasses import dataclass, field as default_field
from datetime import date, timedelta
from math import isfinite
from pathlib import Path, PurePosixPath
from typing import Mapping, Protocol, Sequence

from .gate_result import (
    ADAPTER_FIELD, CHECKS_FIELD, ERROR, FAIL, FULL_SCOPE, KIND_FIELD, OUTCOME_FIELD, PASS, PREFLIGHT_SCOPE,
    REASON_FIELD, REJECTED, SCHEMA_FIELD, TARGETED_SCOPE, CheckResult, Outcome, RunDocument, rejection_kinds,
)
from .json_input import array, field, load_json, mapping
from .policy import AdapterName, Config, UsageError
from .runner import COMPLETED

HISTORY_DAYS = 14
HISTORY_BUDGET_SECONDS = 120
PASS_STREAK = 20
_JUDGED_SCOPES = (FULL_SCOPE, TARGETED_SCOPE)
_NATIVE_FAILURES = (Outcome.FAILED, Outcome.ERRORED)
_NATIVE_RESULTS = (*_NATIVE_FAILURES, Outcome.PASSED)
type Item = tuple[str, ...]


class _ReplayEvidence(Protocol):
    @property
    def outcomes(self) -> Mapping[str, Outcome]: ...

    @property
    def collection_errors(self) -> Mapping[str, str]: ...


class _FailureReplay(Protocol):
    def __call__(
        self, root: Path, spec: object, selection: dict[str, str], *, budget: int,
    ) -> _ReplayEvidence: ...


@dataclass
class ItemHistory:
    """Retain the preflight streak and judged failures for an exact item."""

    runs: int = 0
    failures: int = 0
    consecutive_passes: int = 0
    escapes: int = 0
    timed_runs: int = 0
    seconds: float = 0
    last_failure: date | None = None

    def sample(self, *, passed: bool, seconds: float | None, day: date) -> None:
        """Record a comparable preflight result with optional measured cost."""
        self.runs += 1
        if seconds is not None:
            self.timed_runs += 1
            self.seconds += seconds
        if passed:
            self.consecutive_passes += 1
        else:
            self.failures += 1
            self.judged_failure(day, escaped=False)

    def judged_failure(self, day: date, *, escaped: bool) -> None:
        """Restore a failing history item regardless of its previous pass streak."""
        self.last_failure = max(self.last_failure or day, day)
        self.consecutive_passes = 0
        if escaped:
            self.escapes += 1

    def demoted(self, today: date) -> bool:
        """Require both consecutive passes and elapsed time before demotion."""
        return (
            self.last_failure is not None
            and self.consecutive_passes >= PASS_STREAK
            and self.last_failure <= today - timedelta(days=HISTORY_DAYS)
        )

    def rate(self) -> float:
        """Measure failures per recorded second, with unknown cost sorted last."""
        return self.failures / self.seconds if self.seconds > 0 else 0

    def report(self, today: date) -> dict[str, object]:
        """Expose measured counts and distinguish unknown costs from zero."""
        return {
            "precheck_runs": self.runs,
            "precheck_failures": self.failures,
            "consecutive_passes": self.consecutive_passes,
            "mean_seconds": self.seconds / self.timed_runs if self.timed_runs else None,
            "last_failure": self.last_failure.isoformat() if self.last_failure is not None else None,
            "escapes": self.escapes,
            "demoted": self.demoted(today),
        }


def _item(value: object) -> Item:
    return tuple(field(part, str, "preflight item") for part in array(value, "preflight item"))


def _seconds(value: object) -> float | None:
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, int | float) or not isfinite(value) or value < 0:
        raise ValueError("preflight observation seconds must be finite and nonnegative")
    return float(value)


def _apply_comparison(
    counts: dict[Item, ItemHistory], comparison: Mapping[str, object], day: date, *, replayed: set[str],
) -> None:
    if comparison.get("status") != "measured":
        return
    digest = field(comparison.get("evidence_sha256"), str, "preflight evidence digest")
    samples = array(comparison.get("samples", []), "preflight observations") if digest not in replayed else []
    replayed.add(digest)
    for value in samples:
        sample = mapping(value, "preflight observation")
        key = _item(sample.get("item"))
        passed = field(sample.get("passed"), bool, "preflight observation outcome")
        counts.setdefault(key, ItemHistory()).sample(
            passed=passed, seconds=_seconds(sample.get("seconds")), day=day,
        )
    for escaped in array(comparison.get("escaped_items", []), "escaped preflight items"):
        counts.setdefault(_item(escaped), ItemHistory()).judged_failure(day, escaped=True)


def test_rates(history: Mapping[Item, ItemHistory]) -> dict[str, dict[str, float]]:
    """Expose measured failure rates by trusted suite and exact pytest node ID."""
    rates: dict[str, dict[str, float]] = {}
    for key, item in history.items():
        if len(key) == 3 and key[0] == "test":
            _, suite, node = key
            rates.setdefault(suite, {})[node] = item.rate()
    return rates


def changes(history: Mapping[Item, ItemHistory], today: date) -> dict[str, object]:
    """Report the current membership and the failure rate used to order it."""
    ordered = sorted(history, key=lambda item: (-history[item].rate(), item))
    return {
        "status": "measured" if history else "not measured",
        "pass_streak": PASS_STREAK,
        "failure_free_days": HISTORY_DAYS,
        "items": [{"item": key, **history[key].report(today)} for key in ordered],
        "demoted": [key for key in ordered if history[key].demoted(today)],
        "promoted": [
            key for key in ordered
            if history[key].escapes > 0 and not history[key].demoted(today)
        ],
    }


def pytest_node_path(node: str) -> str:
    """Return the safe repository path in an exact pytest node ID."""
    source, separator, test = node.partition("::")
    path = PurePosixPath(source)
    if (not separator or not test or path.is_absolute() or ".." in path.parts
            or source.startswith("-") or not path.parts or path.as_posix() != source
            or any(ord(character) < 32 for character in node)):
        raise ValueError(f"invalid recorded pytest node ID: {node!r}")
    return source


def _pytest_failure_history(run: Mapping[str, object]) -> dict[str, dict[str, str]] | None:
    selected: dict[str, dict[str, str]] = {}
    try:
        for entry in array(run.get(CHECKS_FIELD, []), "ledger checks"):
            check = mapping(entry, "ledger check")
            outcomes = check.get("test_results")
            if check.get(ADAPTER_FIELD) != AdapterName.PYTHON_TESTS or "test_collection" not in check:
                continue
            if outcomes is None:
                continue
            name = field(check.get("id"), str, "check ID")
            tests = selected.setdefault(name, {})
            for row in array(outcomes, "test results"):
                result = mapping(row, "test outcome")
                if result.get(OUTCOME_FIELD) in _NATIVE_FAILURES:
                    node = field(result.get("id"), str, "pytest node ID")
                    tests[node] = pytest_node_path(node)
    except ValueError as error:
        raise UsageError(f"preflight: cannot read failure history: {error}") from error
    return selected or None


def _replay_failed_nodes(
    root: Path, config: Config, selected: dict[str, dict[str, str]], *,
    fail_fast: bool, replay: _FailureReplay,
) -> dict[str, dict[str, str]]:
    cutoff = time.monotonic() + HISTORY_BUDGET_SECONDS
    outcomes: dict[str, dict[str, str]] = {}
    for name, nodes in selected.items():
        if not nodes:
            continue
        check = config.checks.get(name)
        if check is None or check.adapter != AdapterName.PYTHON_TESTS:
            raise UsageError(f"preflight: prior failed tests have no matching pytest check {name!r}")
        budget = int(cutoff - time.monotonic())
        if budget < 1:
            raise UsageError("preflight: failure-history test budget exhausted")
        evidence = replay(root, check.spec, nodes, budget=budget)
        outcomes[name] = {
            node: evidence.outcomes.get(node, Outcome.NOT_RUN).value for node in nodes
        }
        if evidence.collection_errors:
            raise UsageError(f"preflight: failure-history pytest collection failed for {name!r}")
        if fail_fast and any(value != Outcome.PASSED for value in outcomes[name].values()):
            break
    return outcomes


def run_failure_history(
    root: Path, config: Config, selected: dict[str, dict[str, str]] | None, *,
    fail_fast: bool, replay: _FailureReplay,
) -> tuple[bool, dict[str, object]]:
    """Replay exact history nodes with a shared budget and no additional suite cases."""
    if selected is None:
        return True, {
            "status": "not measured",
            REASON_FIELD: "no recorded native pytest outcomes in the window",
        }
    outcomes = _replay_failed_nodes(root, config, selected, fail_fast=fail_fast, replay=replay)
    passed = all(
        value == Outcome.PASSED for group in outcomes.values() for value in group.values()
    )
    return passed, {
        "status": "passed" if passed else "failed",
        REASON_FIELD: "recent gate failure",
        "outcomes": outcomes,
    }


def impact_history_outcomes(
    document: RunDocument, selected: dict[str, dict[str, str]],
) -> dict[str, dict[str, str]]:
    """Read outcomes of recent failures already included in the bounded impact run."""
    checks = {row["id"]: row for row in document.get(CHECKS_FIELD, [])}
    outcomes = {}
    for name, nodes in selected.items():
        entries = checks.get(name, {}).get("test_results", [])
        native = {
            test.get("id"): test.get(OUTCOME_FIELD)
            for entry in array(entries, "preflight pytest results")
            for test in (mapping(entry, "pytest result"),)
        }
        outcomes[name] = {node: str(native.get(node, Outcome.NOT_RUN)) for node in nodes}
    return outcomes


def _judged_date(run: Mapping[str, object], today: date) -> date | None:
    if run.get(SCHEMA_FIELD) != 1 or not run.get("complete") or run.get("scope") not in _JUDGED_SCOPES:
        return None
    stamp = run.get("evaluation_date")
    if stamp is None:
        return None
    observed = date.fromisoformat(field(stamp, str, "evaluation_date"))
    return observed if observed <= today else None


@dataclass
class _LedgerHistory:
    """Keep the small planning projection of dated gate and preflight outcomes."""

    counts: Counter[str] = default_field(default_factory=Counter)
    items: dict[Item, ItemHistory] = default_field(default_factory=dict)
    failures: dict[str, dict[str, str]] | None = None
    recorded: bool = False

    def add_judgment(self, run: Mapping[str, object], stamp: date, *, recent: bool) -> None:
        """Refresh failed items from a judged verdict even without a paired preflight."""
        kinds = _ledger_rejections(run)
        failures = _pytest_failure_history(run)
        for kind in kinds:
            self.items.setdefault((KIND_FIELD, kind), ItemHistory()).judged_failure(stamp, escaped=False)
        for suite, nodes in (failures or {}).items():
            for node in nodes:
                item = self.items.setdefault(("test", suite, node), ItemHistory())
                item.judged_failure(stamp, escaped=False)
        if recent:
            self.recorded = True
            self.counts.update(kinds)
            if failures is not None:
                if self.failures is None:
                    self.failures = {}
                for suite, nodes in failures.items():
                    self.failures.setdefault(suite, {}).update(nodes)

    def selection(self) -> tuple[dict[str, int], list[str]]:
        """Choose a deterministic prefix covering 90 percent of classified rejections."""
        ranked = sorted(self.counts.items(), key=lambda item: (-item[1], item[0]))
        target = self.counts.total() * 9
        covered = 0
        selected = []
        for kind, count in ranked:
            if covered * 10 >= target:
                break
            selected.append(kind)
            covered += count
        return dict(ranked), selected


def read_ledger_history(path: Path | None, today: date) -> _LedgerHistory:
    """Summarize the runner's recorded judgments in one streaming read."""
    result = _LedgerHistory()
    if path is None:
        return result
    replayed: set[str] = set()
    boundary = today - timedelta(days=HISTORY_DAYS)
    try:
        with path.open(encoding="utf-8") as stream:
            for line in stream:
                run = mapping(load_json(line), "ledger run")
                stamp = _judged_date(run, today)
                if stamp is None:
                    continue
                if history := run.get("preflight_comparison"):
                    comparison = mapping(history, "preflight comparison")
                    _apply_comparison(result.items, comparison, stamp, replayed=replayed)
                result.add_judgment(run, stamp, recent=stamp > boundary)
    except FileNotFoundError:
        return result
    except (OSError, ValueError) as error:
        raise UsageError(f"preflight: cannot read gate history: {error}") from error
    return result


def _ledger_rejections(run: Mapping[str, object]) -> set[str]:
    if (kinds := run.get("rejection_kinds")) is not None:
        return {field(kind, str, "rejection kind") for kind in array(kinds, "rejection kinds")}
    if run.get("decision") == "blocked":
        return {"protected_input"}
    if run.get("decision") not in (REJECTED, ERROR):
        return set()
    checks = (mapping(check, "ledger check") for check in array(run.get(CHECKS_FIELD), CHECKS_FIELD))
    return {
        field(check.get(ADAPTER_FIELD), str, ADAPTER_FIELD) for check in checks
        if check.get(OUTCOME_FIELD) == FAIL and check.get("satisfied") is False
        and check.get("execution") in (None, COMPLETED) and not check.get("caused_by")
    }


def _same_preflight_candidate(prior: Mapping[str, object], judged: RunDocument) -> bool:
    if prior.get("scope") != PREFLIGHT_SCOPE or judged.get("scope") not in _JUDGED_SCOPES:
        return False
    if not judged.get("revision") or prior.get("dirty") is not False or judged.get("dirty") is not False:
        return False
    if any(prior.get(field) != judged.get(field) for field in ("revision", "policy_sha256", "gate_version")):
        return False
    preliminary = mapping(prior.get("trust"), "preflight trust")
    authority = mapping(judged.get("trust"), "judged trust")
    return (
        preliminary.get("digest") == authority.get("digest")
        and preliminary.get("identity_before") == preliminary.get("identity_after")
        and authority.get("identity_before") == authority.get("identity_after")
        and preliminary.get("identity_before") == authority.get("identity_before")
    )


def _kind_observations(prior: Mapping[str, object]) -> list[dict[str, object]]:
    outcomes: dict[str, bool] = {}
    times: dict[str, float] = {}
    for raw in array(prior.get(CHECKS_FIELD, []), "preflight checks"):
        check = mapping(raw, "preflight check")
        if check.get("execution") != COMPLETED or check.get(OUTCOME_FIELD) not in (PASS, FAIL):
            continue
        kind = field(check.get(ADAPTER_FIELD), str, "preflight adapter")
        outcomes[kind] = outcomes.get(kind, True) and check.get("satisfied") is not False
        seconds = _seconds(check.get("duration_seconds"))
        if seconds is not None:
            times[kind] = times.get(kind, 0) + seconds
    return [
        {"item": [KIND_FIELD, kind], "passed": passed, "seconds": times.get(kind)}
        for kind, passed in outcomes.items()
    ]


def _preflight_samples(
    prior: Mapping[str, object], history: Mapping[str, object],
) -> list[dict[str, object]]:
    samples: dict[Item, dict[str, object]] = {}
    for raw in array(prior.get(CHECKS_FIELD, []), "preflight checks"):
        check = mapping(raw, "preflight check")
        for raw_outcome in array(check.get("test_results", []), "preflight test results"):
            item, outcome = _test_sample(check.get("id"), raw_outcome)
            if outcome.get(OUTCOME_FIELD) in _NATIVE_RESULTS:
                samples[item] = {
                    "item": list(item),
                    "passed": outcome.get(OUTCOME_FIELD) == Outcome.PASSED,
                    "seconds": outcome.get("duration_seconds"),
                }
    for suite, outcomes in mapping(history.get("outcomes", {}), "history outcomes").items():
        for node, status in mapping(outcomes, "history suite outcomes").items():
            item = ("test", suite, node)
            if status in _NATIVE_RESULTS:
                samples.setdefault(item, {
                    "item": list(item),
                    "passed": status == Outcome.PASSED,
                    "seconds": None,
                })
    return [*_kind_observations(prior), *samples.values()]


def _test_sample(identifier: object, raw: object) -> tuple[tuple[str, ...], dict[str, object]]:
    row = mapping(raw, "test outcome")
    item = ("test", field(identifier, str, "suite ID"), field(row.get("id"), str, "node ID"))
    return item, row


def _judged_test_failures(results: Sequence[CheckResult]) -> set[tuple[str, ...]]:
    failed = set()
    for check in results:
        entries = check.report_fields.get("test_results", [])
        for raw in array(entries, "judged test results"):
            item, outcome = _test_sample(check.id, raw)
            if outcome.get(OUTCOME_FIELD) in _NATIVE_FAILURES:
                failed.add(item)
    return failed


def compare_preflight(path: Path, judged: RunDocument, results: Sequence[CheckResult]) -> dict[str, object]:
    """Report escaped rejection kinds for matching clean candidate evidence."""
    try:
        report = path.read_bytes()
        prior = mapping(load_json(report.decode("utf-8")), "preflight report")
        if not _same_preflight_candidate(prior, judged):
            return {"status": "not measured", REASON_FIELD: "preflight identity differs from the judged run"}
        limits = mapping(prior.get(PREFLIGHT_SCOPE), PREFLIGHT_SCOPE)
        if limits.get("acceptance") is not False:
            return {
                "status": "not measured",
                REASON_FIELD: "preflight report does not mark its limited authority",
            }
        expected = _ledger_rejections(prior)
        history = mapping(limits.get("failure_history"), "failure history")
        if history.get("status") == "failed":
            expected.add(AdapterName.PYTHON_TESTS)
        observed = set(rejection_kinds(judged, results))
        samples = _preflight_samples(prior, history)
        predicted_items = {_item(sample["item"]) for sample in samples if sample["passed"] is False}
        failed_items = {(KIND_FIELD, kind) for kind in observed} | _judged_test_failures(results)
    except (OSError, ValueError) as error:
        return {"status": "not measured", REASON_FIELD: f"cannot compare preflight evidence: {error}"}
    return {
        "status": "measured", "predicted": sorted(expected),
        "observed": sorted(observed), "escaped": sorted(observed - expected),
        "evidence_sha256": hashlib.sha256(report).hexdigest(),
        "samples": samples, "escaped_items": sorted(failed_items - predicted_items),
    }
